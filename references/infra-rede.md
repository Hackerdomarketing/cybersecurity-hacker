# Infra de rede (VPC, security groups, NACL, peering, egress)

> Consultado por: auditor-interface. Fonte: estudo-base 05 (cobertura indireta: DNS rebinding, SSRF guards, sandbox sem rede) + CIS Benchmarks AWS/GCP/Azure, AWS VPC User Guide, OWASP SSRF Prevention Cheat Sheet.
>
> Observação: o bundle 05 não tem seção dedicada a rede. Este arquivo cobre os checks do auditor-interface com base em documentação oficial de nuvem e CIS. Detalhe de WAF fica com `auditor-seguranca`.

## Princípio operacional

**A rede decide quem consegue sequer bater na porta.** Banco, painel de admin, SSH e serviços internos não devem ter caminho direto a partir da internet. O padrão correto é: só o balanceador/gateway em subnet pública; aplicação e dados em subnets privadas; saída (egress) controlada para que um servidor comprometido não consiga "ligar para casa" nem alcançar o metadata service da nuvem via SSRF.

## O que procurar no código

**Arquivos de IaC (infraestrutura como código):**
- Terraform: `*.tf` com `aws_security_group`, `aws_network_acl`, `aws_vpc`, `aws_subnet`, `aws_db_instance`, `aws_flow_log`, `aws_nat_gateway`, `aws_vpc_peering_connection`, `google_compute_firewall`, `azurerm_network_security_group`
- CloudFormation/CDK: `AWS::EC2::SecurityGroup`, `ec2.Peer.anyIpv4()`
- Docker/Compose: `ports:` publicando `5432`, `3306`, `6379`, `27017`, `9200`
- Kubernetes: `Service` com `type: LoadBalancer`/`NodePort` para banco; ausência de `NetworkPolicy`
- Configs de banco: `listen_addresses = '*'`, `bind 0.0.0.0` (Redis), `bindIp: 0.0.0.0` (Mongo)

**Grep úteis:**
```bash
grep -rnE 'cidr_blocks\s*=\s*\[?"0\.0\.0\.0/0"' --include='*.tf'
grep -rnE '::/0' --include='*.tf'
grep -rnE 'from_port\s*=\s*(22|3389|5432|3306|6379|27017|9200)' --include='*.tf'
grep -rnE 'publicly_accessible\s*=\s*true' --include='*.tf'
grep -rnE 'map_public_ip_on_launch\s*=\s*true' --include='*.tf'
grep -rnE '"(5432|3306|6379|27017):' docker-compose*.yml
grep -rn 'aws_flow_log' --include='*.tf'   # ausência = sem flow logs
grep -rnE 'egress' -A6 --include='*.tf' | grep '0.0.0.0/0'
```

**Banco "serverless" público por design (Supabase, Neon, PlanetScale):** não é achado por si só; o achado é senha fraca, sem TLS obrigatório ou sem allowlist de IP quando o plano oferece.

## Checks com severidade

| Check | Severidade |
|---|---|
| Banco de dados exposto na internet (Postgres/MySQL/Redis/Mongo em `0.0.0.0`, `publicly_accessible = true`, porta publicada no host público) | CRÍTICO |
| Security Group com `0.0.0.0/0` (ou `::/0`) em porta de admin (22 SSH, 3389 RDP, painéis internos) | CRÍTICO |
| Sem segregação de subnets (app e banco em subnet pública, tudo com IP público) | ALTO |
| Workloads sem `NetworkPolicy` em Kubernetes multi-serviço (qualquer pod fala com qualquer pod) | ALTO |
| Metadata service acessível sem IMDSv2 (`http_tokens = "optional"`) em instância que faz fetch de URL do usuário | ALTO (cruza com SSRF em `midia.md`). Atenção: IMDSv2 obrigatório **não é padrão universal** — depende do parâmetro da AMI (`imds-support = v2.0`), do padrão de conta por região (`modify-instance-metadata-defaults`) ou do que o `metadata_options` do launch template/instância define; por isso ler o IaC e não assumir. Padrão real da conta = VALIDAÇÃO HUMANA (fonte oficial conferida em 2026-12-12: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html) |
| IMDSv2 exigido com `http_put_response_hop_limit = 1` em instância que hospeda contêineres que precisam do metadata (a AWS recomenda hop limit 2 em ambiente de contêiner; o limite 2 amplia o alcance, então usar só quando necessário) | BAIXO (informativo; fonte: mesma página da AWS acima) |
| Egress sem allowlist em workload sensível (processa pagamento, mídia de usuário, segredos) | MÉDIO |
| VPC flow logs desativados | MÉDIO |
| Peering de VPC com rotas amplas (`0.0.0.0/0` ou CIDR inteiro) entre prod e não-prod | MÉDIO |
| NAT Gateway compartilhado entre prod e staging | BAIXO (custo + isolamento) |
| Regras de SG/NACL sem `description` (ninguém sabe por que existem) | BAIXO |

## Padrão correto

```hcl
resource "aws_security_group" "banco" {
  vpc_id = aws_vpc.principal.id
  ingress {
    description     = "Postgres apenas da aplicação"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.aplicacao.id]  # nunca 0.0.0.0/0
  }
}

resource "aws_db_instance" "principal" {
  publicly_accessible  = false
  db_subnet_group_name = aws_db_subnet_group.privadas.name
}

resource "aws_flow_log" "vpc" {
  vpc_id       = aws_vpc.principal.id
  traffic_type = "ALL"
  log_destination = aws_cloudwatch_log_group.flow.arn
  iam_role_arn    = aws_iam_role.flow.arn
}

# Instâncias: IMDSv2 obrigatório (hop limit 2 só se contêineres na instância precisarem do metadata)
metadata_options {
  http_endpoint               = "enabled"
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}
```

Acesso administrativo: SSM Session Manager, bastion com IP restrito ou VPN (Tailscale/WireGuard) em vez de porta 22 aberta.

## Antipadrões

- "Abri 0.0.0.0/0 só para testar" e ficou em produção
- Banco publicado no `docker-compose.yml` de produção (`"5432:5432"`) em VPS com IP público
- Uma única subnet pública para tudo porque "é mais simples"
- Egress totalmente aberto em worker que baixa URLs fornecidas pelo usuário (porta para SSRF e exfiltração)
- Staging com peering amplo para prod (comprometer staging = alcançar prod)
- Sem flow logs: incidente acontece e não há registro de quem falou com quem

## Como explicar ao usuário leigo

- **Security Group** [lista de quem pode entrar por qual porta no servidor — como o porteiro com a lista de convidados]. `0.0.0.0/0` = "qualquer pessoa do planeta pode tentar entrar".
- **Banco exposto na internet** [o cofre com os dados dos clientes fica de frente para a rua, em vez de dentro do prédio]. Robôs varrem a internet o tempo todo procurando exatamente essas portas.
- **Subnet pública vs privada** [a recepção do prédio (pública) e os andares internos (privados)]. O visitante só chega na recepção; o cofre fica num andar sem acesso direto.
- **Egress / saída** [controlar para onde o servidor pode ligar]. Se um ladrão entrar, ele não consegue telefonar para fora para mandar o que roubou.
- **Flow logs** [câmera da portaria que registra quem entrou e saiu]. Sem ela, depois do problema ninguém sabe o que aconteceu.
- **Metadata service / IMDSv2** [um balcão interno do servidor na nuvem que entrega as chaves dele]. A versão 2 exige uma senha temporária, então um pedido "falsificado" vindo de fora não consegue pegar as chaves.

## Fontes

- AWS VPC User Guide — Security groups, Network ACLs, VPC Flow Logs, VPC peering
- AWS EC2 User Guide — Instance Metadata Service v2 (IMDSv2) e "Configure instance metadata options for new instances" (padrões por conta/AMI; conferido em 2026-12-12)
- CIS Amazon Web Services Foundations Benchmark (seções de Networking/Logging)
- Kubernetes docs — Network Policies
- OWASP Server-Side Request Forgery Prevention Cheat Sheet
- Estudo-base 05 — itens de DNS rebinding, SSRF guards e "ffmpeg em sandbox sem network"
