# Contêineres (Docker, Compose e Kubernetes)

> Consultado por: auditor-conformidade (família Conformidade & Infra). Fonte: Docker docs (Building best practices, Build secrets, Engine security, Port publishing, `docker run`, Dockerfile reference), Kubernetes docs (Pod Security Standards), CIS Docker Benchmark, projetos Trivy, Grype e Distroless. Fatos conferidos em 2026-12-12.
>
> Fronteira: segredo hardcoded em código de aplicação é do `auditor-seguranca`; banco/porta exposta na rede e `NetworkPolicy` também aparecem em `infra-rede.md`; Terraform/Pulumi em `iac.md`. Este arquivo cobre o que está **dentro** de `Dockerfile`, `docker-compose*.yml`, manifestos Kubernetes e do pipeline que constrói a imagem.

## Princípio operacional

**Contêiner não é caixa-forte, é um processo isolado com cerca baixa.** O que decide o estrago quando a aplicação é invadida é: com qual usuário o processo roda, quais poderes do sistema (capabilities) ele tem, o que está dentro da imagem (segredos, ferramentas, vulnerabilidades) e o que foi plugado nele (`docker.sock`, pastas do host, portas abertas). Regra: **usuário comum, poderes mínimos, imagem pequena e fixada, nenhum segredo dentro da imagem, nada plugado que dê acesso ao host.**

**Stack-aware:** sem `Dockerfile`/Compose/Kubernetes no projeto, este manual vai para "não-aplicáveis". Em plataformas que constroem a imagem por você (Vercel, Netlify, Cloud Run com buildpacks), auditar só o que o projeto controla. Este auditor roda local: avaliar por leitura dos arquivos; `docker build`, `docker scout`, `trivy image` e `grype` são testes ativos — sugerir ao usuário, não executar sem autorização. Se o projeto não usa contêiner, não inventar achado.

## O que procurar no código

- Arquivos: `Dockerfile*`, `*.dockerfile`, `.dockerignore`, `docker-compose*.yml`, `compose*.yaml`, `k8s/`, `manifests/`, `charts/` (Helm), `kustomization.yaml`, `.github/workflows/*` (build e push de imagem), `skaffold.yaml`.

```bash
# Dockerfile: usuário e imagem base
rg -n '^\s*USER\b' -g 'Dockerfile*' -g '*.dockerfile'          # ausência de USER = roda como root
rg -n '^\s*FROM\b' -g 'Dockerfile*' -g '*.dockerfile'          # :latest, sem tag, sem @sha256
rg -n 'FROM .*:latest|FROM [a-z0-9./_-]+\s*(AS .*)?$' -g 'Dockerfile*'
rg -n '@sha256:' -g 'Dockerfile*' -g '*.yaml' -g '*.yml'      # digest fixado

# Segredos na imagem
rg -n -i '^\s*(ARG|ENV)\s+\w*(PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL)\w*' -g 'Dockerfile*'
rg -n -i 'COPY .*(\.env|id_rsa|\.pem|credentials|\.npmrc|\.pypirc|\.aws)' -g 'Dockerfile*'
rg -n -i 'ADD https?://|curl .*\|\s*(sh|bash)|wget .*\|\s*(sh|bash)' -g 'Dockerfile*'
rg -n -- '--mount=type=secret|--mount=type=ssh' -g 'Dockerfile*'   # forma correta
rg -n '^\s*COPY \. |^\s*ADD \. ' -g 'Dockerfile*'              # copia tudo: depende do .dockerignore
ls -a | rg '^\.dockerignore$'; rg -n '\.env|\.git|node_modules|\*\.pem|\*\.key' .dockerignore

# Higiene de build
rg -n 'apt-get install' -g 'Dockerfile*' | rg -v -- '--no-install-recommends'
rg -n 'HEALTHCHECK' -g 'Dockerfile*'
rg -n -c '^\s*FROM\b' -g 'Dockerfile*'                         # 1 FROM = sem multi-stage
rg -n 'sudo|chmod (-R )?(777|a\+rwx)' -g 'Dockerfile*'

# Compose / docker run
rg -n 'privileged:\s*true|--privileged' .
rg -n '/var/run/docker\.sock|/run/docker\.sock' .
rg -n 'network_mode:\s*["'"'"']?host|--network[= ]host|--net=host|pid:\s*["'"'"']?host|ipc:\s*["'"'"']?host' .
rg -n 'cap_add:|--cap-add|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL' -g 'docker-compose*' -g 'compose*' -g '*.sh' -g '*.yml'
rg -n 'cap_drop|no-new-privileges|read_only:\s*true|--read-only|security_opt' -g 'docker-compose*' -g 'compose*'
rg -n 'seccomp[:=]\s*unconfined|apparmor[:=]\s*unconfined' .
rg -n '^\s*-\s*"?(5432|3306|6379|27017|9200|5672|11211|2375)\s*:' -g 'docker-compose*' -g 'compose*'   # porta de banco/serviço publicada
rg -n '^\s*-\s*"?[0-9]+:[0-9]+' -g 'docker-compose*' -g 'compose*' | rg -v '127\.0\.0\.1|\[::1\]'   # publicada em todas as interfaces
rg -n 'volumes:' -A4 -g 'docker-compose*' | rg ':\s*/(:|etc|root|home|var|proc|sys)|- /:/'   # bind mount de pasta sensível do host
rg -n 'image:' -g 'docker-compose*' -g 'compose*' | rg -v '@sha256|:[0-9]'   # sem tag fixa
rg -n 'env_file|environment:' -A6 -g 'docker-compose*' | rg -i 'password|secret|token|key'

# Kubernetes
rg -n 'kind:\s*(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob)' -l -g '*.yaml' -g '*.yml'
rg -n 'privileged:\s*true|allowPrivilegeEscalation:\s*true|hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|hostPath:|runAsUser:\s*0\b|runAsNonRoot:\s*false' -g '*.yaml' -g '*.yml'
rg --files-without-match 'runAsNonRoot|allowPrivilegeEscalation|readOnlyRootFilesystem|seccompProfile|drop:' -g '*.yaml' -g '*.yml' | head   # arquivos sem nenhum campo de securityContext (filtrar só os que têm kind: Pod/Deployment...)
rg -n 'image:\s*\S+:latest|image:\s*[^:@\s]+\s*$' -g '*.yaml' -g '*.yml'
rg -n 'imagePullPolicy|automountServiceAccountToken|serviceAccountName|resources:|limits:' -g '*.yaml' -g '*.yml'
rg -n 'pod-security\.kubernetes\.io/(enforce|audit|warn)' -g '*.yaml' -g '*.yml'   # Pod Security Admission por namespace
rg -n 'kind:\s*Secret' -A6 -g '*.yaml' -g '*.yml' | rg -i 'data:|stringData:'      # Secret com valor commitado

# CI: scan e assinatura de imagem
rg -n -i 'trivy|grype|docker scout|snyk container|anchore|cosign|syft' .github .gitlab-ci.yml 2>/dev/null
```

## Checks com severidade

| Severidade | Check |
|---|---|
| CRÍTICO | Segredo gravado na imagem: `ARG`/`ENV` com senha/token/chave, `COPY .env`/chave privada/`.npmrc` com token, credencial usada em `RUN` sem `--mount=type=secret` (a Docker avisa que valores de build args e variáveis de ambiente persistem na imagem final) |
| CRÍTICO | Mount de `/var/run/docker.sock` dentro de contêiner exposto à internet ou que processa entrada de usuário (dá controle total do daemon do host, equivalente a root no servidor) |
| CRÍTICO | `privileged: true` / `--privileged` em serviço de aplicação (desliga seccomp/AppArmor e entrega todos os dispositivos do host) |
| CRÍTICO | Banco/cache/fila publicado em todas as interfaces de um servidor com IP público (`ports: "5432:5432"`) — o Docker insere as próprias regras de rede e ignora regras do ufw/iptables do host |
| CRÍTICO | API do Docker exposta por TCP sem TLS (`-H tcp://0.0.0.0:2375`, porta 2375) |
| ALTO | Contêiner roda como root (Dockerfile sem `USER`, sem `runAsNonRoot` no Kubernetes) em serviço exposto |
| ALTO | `docker.sock` montado em contêiner interno (CI runner, ferramenta de deploy) sem alternativa (rootless/proxy restrito) |
| ALTO | `cap_add: [ALL]`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `seccomp=unconfined`, `apparmor=unconfined` sem justificativa |
| ALTO | `hostNetwork`/`hostPID`/`hostIPC: true` ou `hostPath` em workload de aplicação (Kubernetes) |
| ALTO | `allowPrivilegeEscalation: true` ou ausente em Pod de aplicação (o perfil Restricted exige `false`; sem declarar, o Pod não cumpre o perfil) |
| ALTO | `COPY . .` sem `.dockerignore` (leva `.env`, `.git`, chaves e `node_modules` para dentro da imagem) |
| ALTO | Imagem de produção sem nenhum scan de vulnerabilidade no CI (Trivy, Grype, Scout) e sem rotina de rebuild |
| ALTO | `curl ... \| sh` / `ADD https://...` sem verificação de checksum/assinatura no build |
| ALTO | Bind mount de pasta sensível do host (`/`, `/etc`, `/root`, `/var/lib/docker`) em contêiner de aplicação |
| MÉDIO | Imagem base `:latest`, sem tag, ou só tag mutável em produção (tags podem apontar para outra imagem amanhã); preferir tag precisa + digest `@sha256:` |
| MÉDIO | Sem `cap_drop: [ALL]` (Compose) / `capabilities.drop: ["ALL"]` (Kubernetes) com adição só do necessário |
| MÉDIO | Sem `no-new-privileges` (Compose/`docker run`) |
| MÉDIO | Sem `seccompProfile: RuntimeDefault` nos Pods (perfil Restricted do Pod Security Standards exige) |
| MÉDIO | Sistema de arquivos gravável (`readOnlyRootFilesystem: false` / sem `read_only: true`) em serviço que não precisa gravar (usar `tmpfs`/volume para pastas gravadas) |
| MÉDIO | Imagem final grande/completa (ubuntu/debian cheia, com compiladores, shell e gerenciador de pacotes) em vez de slim/distroless/alpine; sem multi-stage |
| MÉDIO | Namespace Kubernetes sem Pod Security Admission (`pod-security.kubernetes.io/enforce`) em cluster multi-equipe |
| MÉDIO | `automountServiceAccountToken` ligado por padrão em Pod que não fala com a API do Kubernetes |
| MÉDIO | Secret do Kubernetes commitado com valores em Base64 (Base64 não é criptografia) |
| MÉDIO | Sem `resources.limits` (um contêiner derruba o nó: memória/CPU) |
| MÉDIO | Imagem de terceiro de fonte não verificada (usuário aleatório no Docker Hub) em produção; sem assinatura/proveniência (cosign) |
| BAIXO | Sem `HEALTHCHECK` no Dockerfile (ou `livenessProbe`/`readinessProbe` no Kubernetes) |
| BAIXO | `apt-get install` sem `--no-install-recommends` e sem limpar cache de pacotes na mesma camada |
| BAIXO | `USER` por nome sem UID/GID explícitos (a Docker recomenda UID/GID explícito) |
| BAIXO | Sem Dependabot/Renovate para atualizar tags/digests (fixar digest = optar por não receber correções automáticas) |
| BAIXO | `chmod 777` / `sudo` em Dockerfile |
| BAIXO | Falta de rootless mode / user namespaces no host de produção que roda Docker |
| VALIDAÇÃO HUMANA | Estado real do servidor/cluster (versão do Docker, rootless, configuração do daemon, Pod Security Admission aplicada, vulnerabilidades da imagem já publicada) — o auditor lê arquivos; não executa `docker`, `kubectl`, `trivy` |

## Padrão correto

```dockerfile
# syntax=docker/dockerfile:1
# Multi-stage: compila numa imagem completa, entrega numa mínima
FROM node:22-trixie-slim@sha256:<digest-conferido> AS build
WORKDIR /app
COPY package*.json ./
# Segredo de build (ex.: token de registry privado) só durante este RUN; não fica em camada nenhuma
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
COPY . .
RUN npm run build && npm prune --omit=dev

FROM gcr.io/distroless/nodejs22-debian13:nonroot@sha256:<digest-conferido>
WORKDIR /app
COPY --from=build --chown=65532:65532 /app/dist ./dist
COPY --from=build --chown=65532:65532 /app/node_modules ./node_modules
# UID/GID explícitos e não-root (a tag :nonroot do distroless já roda sem root; o USER deixa isso visível na auditoria)
USER 65532:65532
EXPOSE 3000
# Distroless não tem shell nem curl: o HEALTHCHECK usa o próprio runtime
# (comentário em linha própria: no Dockerfile, "#" depois de uma instrução vira parte dela)
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["dist/server.js"]
```
Build com segredo: `docker build --secret id=npmrc,src=$HOME/.npmrc .` — o segredo vem de arquivo ou variável do momento do build e nunca de `ARG`/`ENV`. (Os nomes de imagem, o UID 65532 e o caminho `/nodejs/bin/node` são exemplos: conferir tag, digest, UID e caminho do binário na imagem escolhida antes de usar; a imagem `gcr.io/distroless/nodejs22-debian13` com a tag `nonroot` consta na lista oficial do projeto Distroless, conferida em 2026-12-12. Os dois estágios usam glibc/Debian de propósito: misturar `alpine` (musl) no build com Debian no runtime quebra módulos nativos.)

`.dockerignore` mínimo:
```
.git
.env
.env.*
*.pem
*.key
node_modules
Dockerfile*
docker-compose*.yml
```

```yaml
# docker-compose.yml — aplicação exposta; banco só na rede interna
services:
  app:
    image: registry.exemplo.com/app:1.4.2@sha256:<digest>
    user: "65532:65532"
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:3000:3000"      # só o proxy reverso do próprio host acessa
    environment:
      DATABASE_URL_FILE: /run/secrets/database_url   # exemplo: a aplicação precisa saber ler o valor de um arquivo
    secrets:
      - database_url
    networks: [publica, interna]    # a porta publicada exige rede NÃO interna
  banco:
    image: postgres:16.4@sha256:<digest>
    # SEM "ports:" — outros serviços da rede interna falam com ele; a internet não
    networks: [interna]
networks:
  publica: {}
  interna:
    internal: true                  # sem saída para a internet
secrets:
  database_url:
    file: ./secrets/database_url.txt   # fora do git (.gitignore)
```

```yaml
# Kubernetes — securityContext no nível do perfil Restricted do Pod Security Standards
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  replicas: 2
  selector:
    matchLabels: { app: app }
  template:
    metadata:
      labels: { app: app }
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: registry.exemplo.com/app:1.4.2@sha256:<digest>
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true     # boa prática; NÃO é exigido pelo Restricted
            capabilities:
              drop: ["ALL"]
          resources:
            limits: { cpu: "500m", memory: "256Mi" }
          readinessProbe:
            httpGet: { path: /health, port: 3000 }
---
# Namespace: o próprio cluster recusa Pods fora do perfil
apiVersion: v1
kind: Namespace
metadata:
  name: producao
  labels:
    pod-security.kubernetes.io/enforce: restricted
```

Scan no CI (ferramenta ativa; rodar no pipeline, não neste auditor): `trivy image --severity HIGH,CRITICAL --exit-code 1 registry.exemplo.com/app:1.4.2` ou `grype registry.exemplo.com/app:1.4.2 --fail-on high`; `trivy config .` para o Dockerfile/Compose/Kubernetes. Reconstruir a imagem com regularidade (`docker build --pull`) para receber correções da base.

## Antipadrões

- Dockerfile sem `USER`: o processo é root dentro do contêiner e, se algo escapar, tem muito mais poder.
- `ENV SENHA=...` ou `ARG TOKEN=...` "só para o build": o valor fica no histórico e nas camadas da imagem; quem puxa a imagem lê (a Docker documenta usar `--mount=type=secret`).
- `COPY . .` sem `.dockerignore`: leva `.env`, `.git` e chaves para dentro da imagem.
- Montar `/var/run/docker.sock` "para o contêiner conseguir fazer deploy/ver os outros contêineres": quem controla o socket controla o servidor.
- `--privileged` "porque deu erro de permissão": resolver adicionando só a capability necessária (`--cap-add`) em vez de entregar tudo.
- `ports: "5432:5432"` em VPS com IP público achando que o firewall (ufw) protege: o Docker publica por fora das regras do ufw; a documentação oficial diz que ufw e Docker são incompatíveis nesse ponto. Corrigir com `127.0.0.1:5432:5432` ou, melhor, sem `ports`.
- `FROM ubuntu:latest` (ou `node:latest`) em produção: a imagem muda sem aviso; build de hoje difere do de ontem.
- Uma única imagem enorme com compilador, git e shell levada para produção (sem multi-stage): mais vulnerabilidades e mais ferramentas para o invasor usar.
- "Fixei o digest, acabou": sem Dependabot/Renovate e rebuild periódico, a imagem fixada apodrece e deixa de receber correção.
- Escanear a imagem só uma vez no dia do lançamento.
- Commitar `kind: Secret` com valor em Base64 achando que está cifrado.

## Como explicar ao usuário leigo

- **Contêiner** [uma caixa lacrada com o seu programa e tudo que ele precisa para rodar, como uma marmita pronta]. **Imagem** [a receita congelada da caixa]; segredo dentro da imagem é como escrever a senha do cofre no rótulo da marmita: quem pegar a marmita lê.
- **Rodar como root** [o programa tem a chave-mestra do prédio]. O correto é entregar um crachá de funcionário comum: se alguém invadir o programa, só alcança o que o crachá abre.
- **Fixar a imagem por versão/digest** [pedir o produto pelo número de série, não por "o mais novo"]. Sem isso, o fornecedor pode trocar a peça e sua obra de hoje sai diferente da de ontem.
- **Multi-stage / imagem mínima (distroless)** [cozinhar na cozinha grande e enviar só o prato pronto, sem a cozinha inteira]. Menos coisa dentro significa menos lugar para defeito se esconder e menos ferramenta para o invasor usar.
- **`.dockerignore`** [a lista do que NÃO entra na mala]. Sem ela, você leva o diário, as chaves de casa e a pasta de rascunhos junto.
- **`docker.sock`** [o controle remoto geral do servidor]. Entregar ao contêiner é dar o controle remoto de todos os portões ao entregador.
- **`--privileged`** [tirar todas as travas e grades da caixa]. A caixa passa a poder mexer no prédio inteiro.
- **Capabilities** [chaves individuais de poderes do sistema: abrir a rede, montar discos]. O certo é tirar todas e devolver só a que o programa realmente usa.
- **Porta de banco publicada** [a porta do cofre dando direto para a rua]. O firewall do servidor (ufw) não enxerga o atalho que o Docker abre; é preciso prender a porta ao próprio servidor (`127.0.0.1`) ou não publicar.
- **Scan de imagem (Trivy/Grype)** [o fiscal que confere a lista de ingredientes contra os recalls conhecidos]. Rodar sempre, porque novos recalls saem todo dia.
- **`securityContext` no Kubernetes** [o regulamento de segurança de cada caixa: quem ela é, o que pode fazer]. O "Pod Security Admission" é o porteiro do bairro que recusa caixa fora do regulamento.
- **HEALTHCHECK** [o termômetro que diz se o programa está vivo]. Sem ele, o sistema não sabe que o programa travou.

## Fontes

- Docker Docs — Building best practices (pin de versão/digest, multi-stage, `USER`, `.dockerignore`, rebuild com `--pull`): https://docs.docker.com/build/building/best-practices/ (conferido em 2026-12-12; a página não cobre HEALTHCHECK nem traz aviso explícito sobre `ARG`)
- Docker Docs — Build secrets (não usar build args/variáveis para segredos; `RUN --mount=type=secret`; `--secret`; SSH mounts): https://docs.docker.com/build/building/secrets/
- Docker Docs — Dockerfile reference (`HEALTHCHECK`, `USER`): https://docs.docker.com/reference/dockerfile/
- Docker Docs — Docker Engine security (daemon como root, rootless, capabilities, user namespaces, exposição do socket): https://docs.docker.com/engine/security/
- Docker Docs — `docker container run` (`--privileged`, `--cap-add/--cap-drop`, `--read-only`, `--security-opt no-new-privileges`, `--tmpfs`, socket): https://docs.docker.com/reference/cli/docker/container/run/
- Docker Docs — Port publishing (publicar em `127.0.0.1`; "publishing container ports is insecure by default"): https://docs.docker.com/engine/network/port-publishing/ e Packet filtering and firewalls (ufw incompatível): https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Kubernetes Docs — Pod Security Admission (rótulos de namespace `pod-security.kubernetes.io/<modo>: <nível>`, modos `enforce`, `audit`, `warn`): https://kubernetes.io/docs/concepts/security/pod-security-admission/
- Kubernetes Docs — Pod Security Standards (perfis Baseline e Restricted: `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `capabilities.drop: ALL`, `seccompProfile`; `readOnlyRootFilesystem` não faz parte dos perfis): https://kubernetes.io/docs/concepts/security/pod-security-standards/
- CIS Docker Benchmark (cisecurity.org/benchmark/docker); CIS Kubernetes Benchmark
- Trivy (github.com/aquasecurity/trivy: imagens, `trivy config`, segredos, misconfig) e Grype (github.com/anchore/grype: scanner de vulnerabilidades de imagens e SBOMs)
- Distroless (github.com/GoogleContainerTools/distroless: imagens só com aplicação e dependências de runtime, sem shell nem gerenciador de pacotes)
