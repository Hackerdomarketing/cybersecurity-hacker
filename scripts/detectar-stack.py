#!/usr/bin/env python3
"""
Detecta a stack (linguagens, frameworks, bancos, nuvem, vendors, arquivos de infra) de um projeto.
Lê só arquivos locais. Entende projeto com várias pastas (monorepo): procura manifestos e arquivos
de infra em qualquer subpasta, sem entrar em node_modules, .venv, vendor etc.
Saída em JSON (padrão) ou YAML simples (--yaml), no formato do Pacote de Contexto.

Uso:
    python3 detectar-stack.py <pasta-do-projeto>
    python3 detectar-stack.py <pasta> --yaml
"""

import fnmatch
import json
import os
import re
import sys
from pathlib import Path

IGNORAR = {"node_modules", ".git", ".venv", "venv", "vendor", "dist", "build", ".next", "__pycache__", "target",
           ".turbo", ".cache", ".output", ".nuxt", ".svelte-kit", "coverage", ".terraform", "Pods"}
PASTAS_OCULTAS_PERMITIDAS = {".github", ".claude", ".gitlab", ".circleci", ".devcontainer", ".security-audit"}
PASTAS_DE_TESTE = {"test", "tests", "__tests__", "spec", "specs", "e2e", "fixtures", "__mocks__", "testdata"}
LIMITE_DE_ARQUIVOS = 60_000

# pacote → (categoria, nome). Vale para npm, PyPI, RubyGems, Composer, crates e módulos Go.
ASSINATURAS = {
    # frameworks JS
    "next": ("frameworks", "Next.js"), "react": ("frameworks", "React"), "vue": ("frameworks", "Vue"),
    "nuxt": ("frameworks", "Nuxt"), "svelte": ("frameworks", "Svelte"), "@sveltejs/kit": ("frameworks", "SvelteKit"),
    "@angular/core": ("frameworks", "Angular"), "express": ("frameworks", "Express"), "fastify": ("frameworks", "Fastify"),
    "@nestjs/core": ("frameworks", "NestJS"), "hono": ("frameworks", "Hono"), "astro": ("frameworks", "Astro"),
    "remix": ("frameworks", "Remix"), "@remix-run/node": ("frameworks", "Remix"), "vite": ("frameworks", "Vite"),
    "graphql": ("frameworks", "GraphQL"), "@apollo/server": ("frameworks", "GraphQL (Apollo)"),
    # frameworks Python / Ruby / PHP / Java
    "django": ("frameworks", "Django"), "fastapi": ("frameworks", "FastAPI"), "flask": ("frameworks", "Flask"),
    "rails": ("frameworks", "Rails"), "sinatra": ("frameworks", "Sinatra"), "laravel/framework": ("frameworks", "Laravel"),
    "symfony/framework-bundle": ("frameworks", "Symfony"), "spring-boot": ("frameworks", "Spring"),
    # Go
    "github.com/gin-gonic/gin": ("frameworks", "Gin"), "github.com/gofiber/fiber": ("frameworks", "Fiber"),
    "github.com/labstack/echo": ("frameworks", "Echo"), "github.com/go-chi/chi": ("frameworks", "chi"),
    "github.com/jackc/pgx": ("bancos", "Postgres"), "github.com/lib/pq": ("bancos", "Postgres"),
    "gorm.io/gorm": ("bancos", "GORM (ORM)"), "github.com/stripe/stripe-go": ("vendors", "Stripe"),
    # Rust
    "actix-web": ("frameworks", "Actix Web"), "axum": ("frameworks", "Axum"), "rocket": ("frameworks", "Rocket"),
    "sqlx": ("bancos", "SQLx"), "diesel": ("bancos", "Diesel (ORM)"), "tokio-postgres": ("bancos", "Postgres"),
    "async-stripe": ("vendors", "Stripe"),
    # bancos / ORMs
    "pg": ("bancos", "Postgres"), "postgres": ("bancos", "Postgres"), "psycopg2": ("bancos", "Postgres"),
    "psycopg2-binary": ("bancos", "Postgres"), "psycopg": ("bancos", "Postgres"), "mysql2": ("bancos", "MySQL"),
    "mysql": ("bancos", "MySQL"), "mongoose": ("bancos", "MongoDB"), "mongodb": ("bancos", "MongoDB"),
    "pymongo": ("bancos", "MongoDB"), "redis": ("bancos", "Redis"), "ioredis": ("bancos", "Redis"),
    "@prisma/client": ("bancos", "Prisma (ORM)"), "drizzle-orm": ("bancos", "Drizzle (ORM)"),
    "sqlalchemy": ("bancos", "SQLAlchemy (ORM)"), "better-sqlite3": ("bancos", "SQLite"),
    "@elastic/elasticsearch": ("bancos", "Elasticsearch"),
    "@supabase/supabase-js": ("vendors", "Supabase"), "@supabase/ssr": ("vendors", "Supabase"),
    "supabase": ("vendors", "Supabase"), "firebase": ("vendors", "Firebase"), "firebase-admin": ("vendors", "Firebase"),
    # auth
    "@clerk/nextjs": ("vendors", "Clerk"), "@clerk/clerk-react": ("vendors", "Clerk"), "next-auth": ("vendors", "NextAuth/Auth.js"),
    "@auth/core": ("vendors", "Auth.js"), "@auth0/nextjs-auth0": ("vendors", "Auth0"), "better-auth": ("vendors", "Better Auth"),
    "jsonwebtoken": ("vendors", "jsonwebtoken (JWT) — conferir se a sessão é montada à mão"),
    "jose": ("vendors", "jose (JWT)"), "bcrypt": ("vendors", "bcrypt"), "passport": ("vendors", "Passport"),
    "devise": ("vendors", "Devise"),
    # pagamentos
    "stripe": ("vendors", "Stripe"), "@stripe/stripe-js": ("vendors", "Stripe"), "stripe/stripe-php": ("vendors", "Stripe"),
    "mercadopago": ("vendors", "Mercado Pago"), "mercadopago/dx-php": ("vendors", "Mercado Pago"),
    "@paypal/checkout-server-sdk": ("vendors", "PayPal"), "pagarme": ("vendors", "Pagar.me"), "asaas": ("vendors", "Asaas"),
    "@lemonsqueezy/lemonsqueezy.js": ("vendors", "Lemon Squeezy"), "@paddle/paddle-js": ("vendors", "Paddle"),
    # analytics / observabilidade
    "posthog-js": ("vendors", "PostHog"), "mixpanel-browser": ("vendors", "Mixpanel"), "@vercel/analytics": ("vendors", "Vercel Analytics"),
    "@sentry/nextjs": ("vendors", "Sentry"), "@sentry/node": ("vendors", "Sentry"), "sentry-sdk": ("vendors", "Sentry"),
    "@hotjar/browser": ("vendors", "Hotjar"), "react-ga4": ("vendors", "Google Analytics"),
    # e-mail / mensagens
    "resend": ("vendors", "Resend"), "@sendgrid/mail": ("vendors", "SendGrid"), "nodemailer": ("vendors", "Nodemailer"),
    "twilio": ("vendors", "Twilio"), "@aws-sdk/client-ses": ("vendors", "AWS SES"),
    # IA
    "openai": ("vendors", "OpenAI"), "@anthropic-ai/sdk": ("vendors", "Anthropic"), "anthropic": ("vendors", "Anthropic"),
    "ai": ("vendors", "Vercel AI SDK"), "langchain": ("vendors", "LangChain"), "@google/generative-ai": ("vendors", "Gemini"),
    "@modelcontextprotocol/sdk": ("vendors", "MCP"), "mcp": ("vendors", "MCP"),
    # storage / filas
    "@aws-sdk/client-s3": ("vendors", "AWS S3"), "uploadthing": ("vendors", "UploadThing"), "bullmq": ("vendors", "BullMQ"),
    "@upstash/redis": ("vendors", "Upstash"), "@upstash/ratelimit": ("vendors", "Upstash Ratelimit"), "inngest": ("vendors", "Inngest"),
    "@trigger.dev/sdk": ("vendors", "Trigger.dev"), "celery": ("vendors", "Celery"), "sidekiq": ("vendors", "Sidekiq"),
}

ARQUIVOS_DE_INFRA = {
    "Dockerfile": "Dockerfile", "docker-compose.yml": "docker-compose", "docker-compose.yaml": "docker-compose",
    "compose.yml": "docker-compose", "compose.yaml": "docker-compose",
    "vercel.json": "Vercel", "netlify.toml": "Netlify", "fly.toml": "Fly.io", "railway.json": "Railway",
    "render.yaml": "Render", "wrangler.toml": "Cloudflare Workers", "wrangler.json": "Cloudflare Workers",
    "wrangler.jsonc": "Cloudflare Workers", "serverless.yml": "Serverless Framework",
    "firebase.json": "Firebase", "supabase/config.toml": "Supabase (local)", "app.yaml": "Google App Engine",
    ".gitlab-ci.yml": "GitLab CI", "Jenkinsfile": "Jenkins", "_headers": "Cloudflare/Netlify Pages", "_redirects": "Cloudflare/Netlify Pages",
}
NUVEM_POR_INFRA = {"Vercel": "Vercel", "Netlify": "Netlify", "Fly.io": "Fly.io", "Railway": "Railway", "Render": "Render",
                   "Cloudflare Workers": "Cloudflare", "Firebase": "GCP/Firebase", "Google App Engine": "GCP"}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb",
             "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "Cargo.lock", "go.sum", "Gemfile.lock",
             "composer.lock", "packages.lock.json", "pubspec.lock", "mix.lock"}


def listar_arquivos(pasta):
    """Percorre a pasta uma vez, sem entrar em pastas de dependências e cache."""
    arquivos = []
    for raiz, pastas, nomes in os.walk(pasta):
        pastas[:] = sorted(p for p in pastas if p not in IGNORAR and (not p.startswith(".") or p in PASTAS_OCULTAS_PERMITIDAS))
        for nome in nomes:
            arquivos.append(Path(raiz, nome).relative_to(pasta))
            if len(arquivos) >= LIMITE_DE_ARQUIVOS:
                return arquivos, True
    return arquivos, False


def com_nome(arquivos, padrao):
    """Arquivos cujo nome (ou fim de caminho, se o padrão tem '/') casa com o padrão."""
    for rel in arquivos:
        alvo = rel.as_posix() if "/" in padrao else rel.name
        if fnmatch.fnmatch(alvo, padrao) or ("/" in padrao and alvo.endswith("/" + padrao)) or alvo == padrao:
            yield rel


def adicionar(resultado, categoria, nome):
    if nome not in resultado[categoria]:
        resultado[categoria].append(nome)


def registrar(resultado, nome_pacote, versao=None):
    chave = nome_pacote.strip().lower()
    alvo = ASSINATURAS.get(chave) or next((v for k, v in ASSINATURAS.items() if "/" in k and chave.startswith(k)), None)
    if alvo:
        adicionar(resultado, alvo[0], alvo[1])
        if versao:
            resultado["versoes"].setdefault(alvo[1], versao)


def pacotes_de(rel, texto):
    """Devolve [(nome, versão)] declarados no manifesto, conforme o ecossistema."""
    nome = rel.name
    if nome == "package.json" or nome == "composer.json":
        try:
            dados = json.loads(texto)
        except ValueError:
            return []
        chaves = ("dependencies", "devDependencies") if nome == "package.json" else ("require", "require-dev")
        return [(k, v) for c in chaves for k, v in (dados.get(c) or {}).items()]
    if nome == "requirements.txt" or nome.startswith("requirements"):
        saida = []
        for linha in texto.splitlines():
            m = re.match(r"\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:==\s*([\w.\-]+))?", linha)
            if m and not linha.strip().startswith(("#", "-")):
                saida.append((m.group(1), m.group(2)))
        return saida
    if nome in ("pyproject.toml", "Pipfile"):
        return [(m.group(1), None) for m in re.finditer(r"""(?m)^\s*["']?([A-Za-z0-9_.\-]+)\s*(?:[=<>~!]|["'])""", texto)]
    if nome == "go.mod":
        return [(m.group(1), m.group(2)) for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w.\-/]+)\s+(v[\w.\-+]+)", texto)]
    if nome == "Cargo.toml":
        secao, saida = "", []
        for linha in texto.splitlines():
            if linha.strip().startswith("["):
                secao = linha.strip()
                continue
            m = re.match(r"\s*([A-Za-z0-9_\-]+)\s*=", linha)
            if m and "dependencies" in secao:
                saida.append((m.group(1), None))
        return saida
    if nome == "Gemfile":
        return [(m.group(1), None) for m in re.finditer(r"""(?m)^\s*gem\s+['"]([\w\-]+)['"]""", texto)]
    if nome in ("pom.xml", "build.gradle", "build.gradle.kts"):
        return [(m.group(1), None) for m in re.finditer(r"(spring-boot)", texto)]
    return []


LINGUAGEM_DO_MANIFESTO = {
    "requirements.txt": "Python", "pyproject.toml": "Python", "Pipfile": "Python", "go.mod": "Go", "Cargo.toml": "Rust",
    "composer.json": "PHP", "Gemfile": "Ruby", "pom.xml": "Java", "build.gradle": "Java/Kotlin",
    "build.gradle.kts": "Kotlin", "Package.swift": "Swift",
}


def ler_dependencias(pasta, arquivos, resultado):
    nomes_de_manifesto = set(LINGUAGEM_DO_MANIFESTO) | {"package.json"}
    for rel in arquivos:
        if rel.name not in nomes_de_manifesto and not re.fullmatch(r"requirements[\w\-]*\.txt", rel.name):
            continue
        try:
            texto = (pasta / rel).read_text(errors="ignore")
        except OSError:
            continue
        if rel.name == "package.json":
            tem_ts = (pasta / rel.parent / "tsconfig.json").exists()
            adicionar(resultado, "linguagens", "TypeScript" if tem_ts else "JavaScript")
        else:
            adicionar(resultado, "linguagens", LINGUAGEM_DO_MANIFESTO.get(rel.name, "Python"))
        resultado["manifestos"].append(rel.as_posix())
        for nome, versao in pacotes_de(rel, texto):
            registrar(resultado, nome, versao)
    if any(rel.suffix == ".csproj" for rel in arquivos):
        adicionar(resultado, "linguagens", "C#")
    resultado["lockfiles"] = sorted(rel.as_posix() for rel in arquivos if rel.name in LOCKFILES)


def ler_infra(pasta, arquivos, resultado):
    for padrao, rotulo in ARQUIVOS_DE_INFRA.items():
        encontrados = sorted(rel.as_posix() for rel in com_nome(arquivos, padrao))
        if encontrados:
            adicionar(resultado, "infra_files", encontrados[0] if len(encontrados) == 1 else f"{padrao} ({len(encontrados)}x)")
            if rotulo in NUVEM_POR_INFRA:
                adicionar(resultado, "cloud", NUVEM_POR_INFRA[rotulo])
    pastas = {p for rel in arquivos for p in [rel.parent.as_posix()]}
    if any(p == ".github/workflows" for p in pastas):
        adicionar(resultado, "infra_files", ".github/workflows/")
    for nome_pasta, rotulo in (("terraform", "terraform/"), ("k8s", "Kubernetes"), ("helm", "Helm"),
                               ("pulumi", "Pulumi"), ("supabase/migrations", "supabase/migrations/")):
        if any(p == nome_pasta or p.endswith("/" + nome_pasta) or p.startswith(nome_pasta + "/") for p in pastas):
            adicionar(resultado, "infra_files", rotulo)
    if any(rel.suffix == ".tf" for rel in arquivos):
        adicionar(resultado, "infra_files", "*.tf (Terraform)")
    if "Supabase" in resultado["vendors"] or any("supabase/" in rel.as_posix() for rel in arquivos):
        adicionar(resultado, "bancos", "Postgres (Supabase)")
    envs = sorted(rel.as_posix() for rel in arquivos if rel.name.startswith(".env"))
    resultado["arquivos_env"] = envs
    texto_envs = " ".join((pasta / e).read_text(errors="ignore") for e in envs
                          if e.endswith((".example", ".sample", ".exemplo", ".template")))
    for marcador, nuvem in (("AWS_", "AWS"), ("GOOGLE_CLOUD", "GCP"), ("AZURE_", "Azure"), ("CLOUDFLARE_", "Cloudflare")):
        if marcador in texto_envs:
            adicionar(resultado, "cloud", nuvem)


def eh_teste(rel):
    return any(p.lower() in PASTAS_DE_TESTE for p in rel.parts[:-1]) or \
        bool(re.search(r"\.(test|spec)\.[a-z]+$|_test\.(go|py)$|^test_.*\.py$", rel.name))


def sinais_de_superficie(arquivos, resultado):
    """Pistas de onde estão as superfícies sensíveis (para escolher foco e montar a ficha do MODO C)."""
    padroes = {
        "checkout/pagamento": r"(checkout|payment|pagamento|cobranca|billing|webhook)",
        "cupom": r"(coupon|cupom|discount|desconto|promo)",
        "login/auth": r"(login|signin|sign-in|signup|cadastro|password|senha|(^|/)auth)",
        "admin": r"(^|/)admin",
        "upload": r"(upload|avatar|attachment|anexo)",
        "ia/llm": r"(prompt|completion|chat|llm|openai|anthropic|agent|mcp)",
    }
    extensoes = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".rb", ".php", ".go", ".rs", ".vue", ".svelte", ".java", ".kt", ".cs"}
    achados = {k: [] for k in padroes}
    for rel in arquivos:
        if rel.suffix not in extensoes or eh_teste(rel):
            continue
        for chave, rx in padroes.items():
            if re.search(rx, rel.as_posix(), re.I) and len(achados[chave]) < 15:
                achados[chave].append(rel.as_posix())
    resultado["superficies"] = {k: v for k, v in achados.items() if v}


def detectar(pasta):
    pasta = Path(pasta).expanduser().resolve()
    arquivos, cortado = listar_arquivos(pasta)
    resultado = {"projeto_root": str(pasta), "linguagens": [], "frameworks": [], "bancos": [], "cloud": [],
                 "infra_files": [], "vendors": [], "versoes": {}, "manifestos": [], "lockfiles": []}
    ler_dependencias(pasta, arquivos, resultado)
    ler_infra(pasta, arquivos, resultado)
    sinais_de_superficie(arquivos, resultado)
    if cortado:
        resultado["aviso"] = f"projeto muito grande: só os primeiros {LIMITE_DE_ARQUIVOS} arquivos foram olhados"
    return resultado


def para_yaml(d, nivel=0):
    linhas, recuo = [], "  " * nivel
    for k, v in d.items():
        if isinstance(v, dict):
            linhas.append(f"{recuo}{k}:")
            linhas.append(para_yaml(v, nivel + 1) if v else f"{recuo}  {{}}")
        elif isinstance(v, list):
            linhas.append(f"{recuo}{k}: [{', '.join(json.dumps(str(x), ensure_ascii=False) for x in v)}]")
        else:
            linhas.append(f"{recuo}{k}: {json.dumps(v, ensure_ascii=False) if isinstance(v, str) else v}")
    return "\n".join(linhas)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    r = detectar(sys.argv[1])
    print(para_yaml(r) if "--yaml" in sys.argv else json.dumps(r, ensure_ascii=False, indent=2))
