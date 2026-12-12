# Storage de Objetos (S3 / R2 / GCS / Azure Blob / Supabase Storage) + Upload

> Consultado por: auditor-dados. Fonte: estudo-base 04 (domínio Storage de Objetos) + AWS S3 Security Best Practices, GCS Security, Cloudflare R2 docs, Supabase Storage Access Control. **Upload em profundidade (tipo real, imagem, vídeo, zip, Office/PDF, SVG, SSRF, vídeo de curso pago) está em `references/midia.md`** — não duplicar aqui; magic bytes: `ai-vibe-coding.md` ITEM 17; isolamento por usuário: ITEM 16.

## Princípio operacional

**Storage de objetos não é file system, não é CDN e não é banco.** Modelo: bucket + key + metadata, sem hierarquia real (prefixo é convenção). Regra de ouro: **toda escrita do cliente passa por presigned URL — o servidor nunca recebe o byte; toda leitura sensível passa por signed URL com expiração curta. Bucket público é sempre intencional, nunca default.** E quem assina a URL é responsável: assinar com role de permissão mínima, nunca com credencial root.

## O que procurar no código

```bash
# IaC / config de bucket
grep -rnE 'acl\s*=\s*"public-read|BlockPublicAcls\s*=\s*false|block_public_(acls|policy)\s*=\s*false' terraform/ infra/ 2>/dev/null
grep -rnE '"Principal"\s*:\s*"\*"|"Principal"\s*:\s*\{\s*"AWS"\s*:\s*"\*"' . 2>/dev/null   # policy para todos
grep -rnE 'allUsers|allAuthenticatedUsers' . 2>/dev/null                                    # GCS público
grep -rnE 'versioning|object_lock|mfa_delete|lifecycle_rule|server_side_encryption' terraform/ 2>/dev/null
grep -rnE 'AllowedOrigins.*\*|origin:\s*\[?["'"'"']\*' . 2>/dev/null                        # CORS aberto
# Presigned URL com expiração longa
grep -rnE 'expiresIn:\s*[0-9]{5,}|Expires[In]*\s*[=:]\s*[0-9]{5,}|expiration=timedelta\((days|hours)' src/
# Supabase Storage
grep -rnE "createBucket\(.*public:\s*true|storage\.objects" src/ supabase/ 2>/dev/null
# Upload (validação de tipo, tamanho, re-encoding): greps em references/midia.md
# Key com dado pessoal
grep -rnE 'Key:\s*`[^`]*\$\{[^}]*(email|cpf|name|nome)' src/
```

## Checks com severidade

### Bucket / configuração
| Check | Severidade |
|---|---|
| Bucket público sem necessidade / Block Public Access desligado | **CRÍTICO** |
| Bucket policy permissiva (`s3:GetObject` ou `s3:*` para `Principal: *`) | **CRÍTICO** |
| **Sem isolamento por usuário** (ITEM 16): qualquer usuário lista/lê arquivo de outro — falta prefixo `user_id/`, RLS em `storage.objects` (Supabase) ou checagem de dono antes de assinar a URL | **CRÍTICO** |
| Sem encryption-at-rest (nem SSE-S3) | **ALTO** |
| Sem versioning em bucket de dado crítico | **ALTO** |
| Sem MFA Delete em bucket de backup | **ALTO** |
| Sem Object Lock (modo **Compliance**) em bucket de evidência/backup/audit log | **ALTO** |
| Presigned URL com TTL > 1h (bundle recomenda ≤ 15 min download, ≤ 1h upload) | **MÉDIO** |
| Presigned POST sem `content-length-range` e `Content-Type` na policy (S3/GCS; no **R2** não existe presigned POST — usar PUT e conferir tamanho depois) | **MÉDIO** |
| CORS com origin `*` em bucket que serve frontend | **MÉDIO** |
| Sem lifecycle rule (transição, expiração de versões antigas, abort de multipart incompleto) | **MÉDIO** |
| ACLs legadas habilitadas (sem Object Ownership: Bucket owner enforced) | **MÉDIO** |
| Sem access logging / CloudTrail data events em bucket sensível | **MÉDIO** |
| Object key contendo email/CPF (`joao@x.com/rg.pdf`) | **MÉDIO** |
| Sem tags de classificação de dados / sem scan de PII (Macie/DLP) | **BAIXO** |

### Upload de arquivos (detalhe, código e demais checks em `references/midia.md`)
| Check | Severidade |
|---|---|
| Upload sem conferir o tipo real (magic bytes) | **ALTO, CRÍTICO quando o arquivo é servido na mesma origem ou executado** |
| Bytes do upload passando pelo backend em vez de presigned direto ao storage | **BAIXO** (custo/timeout, não brecha) |

Os demais itens de upload (tamanho máximo, `nosniff`, re-encoding, `Content-Disposition`, domínio separado, zip bomb/Zip Slip, Office/PDF) ficam em `midia.md`.

## Padrão correto

```ts
// Servidor: confere dono, assina URL curta com prefixo do usuário
const key = `${session.userId}/${crypto.randomUUID()}.jpg`          // UUID, sem PII na key
const { url, fields } = await createPresignedPost(s3, {
  Bucket: 'uploads-privados', Key: key, Expires: 600,                // 10 min
  Conditions: [['content-length-range', 1, 5 * 1024 * 1024], ['eq', '$Content-Type', 'image/jpeg']],
})
// Download: só assina se o objeto pertence ao usuário
if (!key.startsWith(`${session.userId}/`)) throw new Forbidden()
const link = await getSignedUrl(s3, new GetObjectCommand({ Bucket, Key: key }), { expiresIn: 300 })
```
```sql
-- Supabase Storage: cada usuário só vê a própria pasta
create policy "dono le" on storage.objects for select
  using (bucket_id = 'uploads' and (storage.foldername(name))[1] = auth.uid()::text);
```
Depois do upload: validar magic bytes + re-encodar em worker (ver `midia.md` e ITEM 17) antes de liberar o arquivo.

**Cloudflare R2 não aceita presigned POST.** O exemplo `createPresignedPost` acima vale para AWS S3 (e GCS tem equivalente próprio). No R2, a documentação oficial diz que `POST` (upload multipart por formulário HTML) "is not currently supported"; as URLs pré-assinadas suportam `GET`, `HEAD`, `PUT` e `DELETE`, expiração de 1 segundo a 7 dias, e **não funcionam em domínio customizado** (só no endpoint S3 `<ACCOUNT_ID>.r2.cloudflarestorage.com`) (fonte oficial conferida em 2026-12-12: https://developers.cloudflare.com/r2/api/s3/presigned-urls/). Consequência: sem a política `content-length-range`/`Content-Type` do POST, use **presigned `PUT`** com `ContentType` assinado, gere URL curta (≤ 10 min) e **limite o tamanho depois**: confira o `HeadObject` (`ContentLength`) no webhook/worker e apague o que passar do limite (regras de ciclo de vida para abortar multipart incompleto). Não prometa restrição de tamanho que o R2 não impõe no upload.

## Antipadrões

- Bucket público "porque o frontend precisa" — resolve-se com signed URL ou CDN com Origin Access Control
- Presigned URL de 7 dias "pra simplificar" — vira credencial perpétua se vazar
- Guardar imagem/PDF no banco como BLOB — explode IOPS e backup
- Backups na mesma conta cloud da produção (ver `backup.md`)
- Object Lock em modo Governance achando que é WORM — admin ainda apaga; só Compliance é WORM real
- Lifecycle de expiração sem filtro de prefixo — pode apagar o bucket inteiro
- Versioning ligado sem lifecycle de versões antigas — custo cresce silenciosamente
- Listar o bucket inteiro no front e "esconder" na UI os arquivos dos outros

## Como explicar ao usuário leigo

- **Bucket** [pasta na nuvem onde ficam arquivos: fotos, PDFs, comprovantes]. Bucket público é uma pasta com a porta da rua aberta: qualquer um que achar o endereço entra.
- **Presigned/signed URL** [link temporário que dá acesso a um único arquivo por poucos minutos]. É como um ingresso com hora marcada: vale para aquele show, naquele horário, e depois vira papel.
- **Isolamento por usuário** [cada cliente só enxerga a própria pasta]. Sem isso é como um condomínio onde a chave do seu apartamento abre o de todos os vizinhos.
- **Magic bytes** [a "assinatura" interna que todo arquivo tem nos primeiros bytes]. Checar só o nome (`.png`) é aceitar quem diz "sou entregador" sem olhar o crachá. Detalhes de upload em `midia.md`.
- **Object Lock / versionamento** [trava que impede apagar ou sobrescrever por um prazo; versionamento guarda as versões antigas]. É o cofre com fechadura de tempo: nem o gerente abre antes da hora.

## Fontes

- Estudo-base 04 — Domínio Storage de Objetos (checks, antipadrões, triangulação presigned URL e Object Lock Compliance)
- AWS S3 Security Best Practices (Block Public Access, Object Ownership, SSE-KMS, Object Lock, Access Analyzer, Macie)
- Google Cloud Storage Security (Uniform bucket-level access, CMEK, Signed URLs, Bucket Lock)
- Cloudflare R2 docs (API S3, presigned URLs); Supabase Storage Access Control (RLS em `storage.objects`)
- OWASP File Upload Cheat Sheet (detalhado em `references/midia.md`)
- Cloudflare R2 — presigned URLs (sem suporte a POST): https://developers.cloudflare.com/r2/api/s3/presigned-urls/
- `references/ai-vibe-coding.md` itens 16 e 17
