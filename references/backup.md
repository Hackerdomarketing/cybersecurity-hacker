# Backup (frequência, restore testado, criptografia, imutabilidade, PITR)

> Consultado por: auditor-dados. Fonte: estudo-base 04 (Object Lock, versioning, backup fora da conta de produção, triangulação "backup imutável fora da conta" e anti-ransomware) + PostgreSQL docs (Continuous Archiving and PITR), AWS Backup / RDS automated backups, NIST CSF (função Recover), CISA ransomware guidance, docs pgBackRest / WAL-G / restic. Fonte canônica do requisito "automatizado + testado": `ai-vibe-coding.md` ITEM 22 (compartilhado com `auditor-operacao`, que cobre DR/RTO; aqui o foco é o dado).

## Princípio operacional

**Backup que nunca foi restaurado não é backup — é esperança.** O que importa não é "existe um arquivo de dump", e sim: *em quanto tempo eu volto* (RTO) e *quanto dado eu perco* (RPO), comprovado por restore testado. E contra ransomware ou credencial vazada, o backup precisa estar **fora do alcance de quem compromete a produção**: outra conta/projeto, imutável (Object Lock Compliance), criptografado. Regra prática consagrada: **3-2-1** — 3 cópias, em 2 mídias/serviços diferentes, 1 fora do local (outra conta/região).

## O que procurar no código

```bash
ls scripts/backup* scripts/*dump* pgbackrest.conf .wal-g* db.yaml 2>/dev/null
grep -rnE 'pg_dump|pg_basebackup|mysqldump|mongodump|pgbackrest|wal-g|barman|restic|borg|rclone|aws backup' . 2>/dev/null
grep -rnE 'backup_retention_period|backup_window|point_in_time|pitr|copy_tags_to_snapshot|deletion_protection' terraform/ 2>/dev/null
grep -rnE 'archive_mode|archive_command|wal_level' . 2>/dev/null                     # pré-requisito de PITR self-hosted
# Criptografia do backup
grep -rnE 'pg_dump[^|]*\|\s*(gzip|gz)?\s*>|mongodump[^|]*--out' . 2>/dev/null       # dump em claro
grep -rnE 'gpg|age -r|openssl enc|--encrypt|storage_encrypted\s*=\s*true|kms_key' scripts/ terraform/ 2>/dev/null
# Destino: mesma conta/bucket? imutável?
grep -rnE 's3://[^ ]*backup|gs://[^ ]*backup' scripts/ .github/ 2>/dev/null
grep -rnE 'object_lock|ObjectLockConfiguration|mode\s*=\s*"COMPLIANCE"' terraform/ 2>/dev/null
# Dump esquecido em lugar público
find . -path ./node_modules -prune -o \( -name '*.sql' -o -name '*.dump' -o -name '*.sql.gz' -o -name '*.bak' \) -print 2>/dev/null | grep -vE 'migrations?/'
# Teste de restore automatizado?
grep -rnE 'pg_restore|restore|verify' .github/workflows/ scripts/ 2>/dev/null
```
Plataformas gerenciadas (Supabase, Neon, RDS, Atlas, PlanetScale): verificar no painel/IaC se backup diário e PITR estão ativos no plano contratado e qual a retenção — muitas vezes PITR é recurso pago à parte. Sem acesso ao painel → **VALIDAÇÃO HUMANA**.

## Checks com severidade

| # | Check | Severidade |
|---|---|---|
| B1 | Backup nunca testado (nenhum restore registrado/automatizado) — ITEM 22 | **CRÍTICO** |
| B2 | Nenhum backup automatizado do banco principal | **CRÍTICO** |
| B3 | Dump `.sql`/`.dump` em pasta pública, repositório ou bucket público | **CRÍTICO** |
| B4 | Backup sem criptografia (dump em claro no bucket/disco) | **ALTO** |
| B5 | Backup na mesma conta/projeto cloud e com a mesma credencial da produção (ransomware leva os dois) | **ALTO** |
| B6 | Sem PITR (Point-in-Time Recovery) em banco crítico — só snapshot diário (perde até 24 h) | **ALTO** |
| B7 | Bucket de backup sem versioning/Object Lock (Compliance)/MFA Delete (ver `storage-objetos.md`) | **ALTO** |
| B8 | Backup na mesma região quando o negócio não tolera indisponibilidade regional | **MÉDIO** |
| B9 | Sem retenção mínima documentada (ou retenção infinita de PII sem justificativa) | **MÉDIO** |
| B10 | Sem alerta de falha do job de backup (falha silenciosa há semanas) | **MÉDIO** |
| B11 | Backup cobre só o banco — esquece storage de arquivos, secrets/config, índice de busca não reconstruível | **MÉDIO** |
| B12 | `deletion_protection` desligado no banco gerenciado | **BAIXO** |

## Padrão correto

```bash
# Dump lógico criptografado e enviado para conta separada (complemento ao PITR, não substituto)
set -euo pipefail
ARQ="db-$(date -u +%Y-%m-%dT%H%M).dump.age"
pg_dump --format=custom "$DATABASE_URL_READONLY" | age -r "$BACKUP_AGE_PUBLIC_KEY" > "$ARQ"
aws s3 cp "$ARQ" "s3://empresa-backups-contaisolada/postgres/" --profile backup-writer   # só PutObject
```
```bash
# Teste de restore (agendado, ex. mensal no CI): restaura num banco descartável e confere
age -d -i chave.txt "$ARQ" | pg_restore --dbname "$DB_TESTE_RESTORE" --no-owner
psql "$DB_TESTE_RESTORE" -c "select count(*) from pedidos where created_at > now() - interval '2 days';"
```
Bucket de destino: versioning + Object Lock **Compliance** com retenção definida + lifecycle para classe fria; a credencial de backup só **escreve**, não apaga. Self-hosted Postgres: `archive_mode=on` + pgBackRest/WAL-G para PITR. Documentar RPO/RTO alvo e anotar data e duração do último restore real.

## Antipadrões

- "O provedor faz backup" sem saber retenção, plano, nem nunca ter restaurado
- Dump diário no mesmo servidor do banco (o disco morre, os dois somem)
- Backup no mesmo bucket/conta, com a mesma chave que o app usa
- Object Lock em modo Governance achando que é imutável
- Backup.sql esquecido dentro de `public/` ou commitado no git
- Testar restore só "quando precisar" — no dia do incidente

## Como explicar ao usuário leigo

- **Backup** [cópia de segurança dos dados do seu negócio: clientes, vendas, acessos]. É o seguro do carro: só serve se, na hora do acidente, ele realmente paga.
- **Teste de restore** [pegar a cópia e reconstruir o sistema de verdade, para provar que funciona]. É ligar o gerador de energia uma vez por mês, e não descobrir no apagão que ele estava sem óleo.
- **PITR** [voltar o banco para um minuto exato do passado, por exemplo 14h02, antes de alguém apagar algo]. É o "desfazer" do Word, só que para o banco inteiro — sem ele você volta para a cópia de ontem à noite e perde o dia.
- **Imutável / fora da conta** [cópia que ninguém consegue apagar por um prazo, guardada em outro "endereço"]. Se um invasor entrar no seu sistema, ele não alcança o cofre que fica em outro prédio e tem fechadura de tempo.
- **Criptografia do backup** [a cópia é guardada embaralhada, só abre com uma chave]. Se alguém roubar o pen drive, só leva um monte de letras sem sentido.

## Fontes

- Estudo-base 04 — Object Lock (Governance vs Compliance), versioning + MFA Delete, replicação para conta isolada, "re-criação destrutiva testada nos últimos 90 dias", backup do DW em conta separada; triangulação "backup imutável fora da conta de produção" (AWS Security Blog, CISA, NIST CSF Recover)
- PostgreSQL docs — Continuous Archiving and Point-in-Time Recovery; pgBackRest, WAL-G
- AWS RDS automated backups/PITR; AWS Backup (Vault Lock); S3 Object Lock
- CISA #StopRansomware Guide (backups offline/imutáveis e testados); NIST Cybersecurity Framework — Recover
- `references/ai-vibe-coding.md` ITEM 22; `references/storage-objetos.md`
