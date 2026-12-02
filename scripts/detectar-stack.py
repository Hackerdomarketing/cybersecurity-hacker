#!/usr/bin/env python3
"""
Detecta a stack (linguagens, frameworks, bancos, nuvem, vendors, arquivos de infra) de um projeto.
Lê só arquivos locais. Saída em JSON (padrão) ou YAML simples (--yaml), no formato do Pacote de Contexto.

Uso:
    python3 detectar-stack.py <pasta-do-projeto>
    python3 detectar-stack.py <pasta> --yaml
"""

import json
import re
import sys
from pathlib import Path

IGNORAR = {"node_modules", ".git", ".venv", "venv", "vendor", "dist", "build", ".next", "__pycache__", "target"}

# pacote/trecho → (categoria, nome)
ASSINATURAS = {
    # frameworks
    "next": ("frameworks", "Next.js"), "react": ("frameworks", "React"), "vue": ("frameworks", "Vue"),
    "nuxt": ("frameworks", "Nuxt"), "svelte": ("frameworks", "Svelte"), "@sveltejs/kit": ("frameworks", "SvelteKit"),
    "@angular/core": ("frameworks", "Angular"), "express": ("frameworks", "Express"), "fastify": ("frameworks", "Fastify"),
    "@nestjs/core": ("frameworks", "NestJS"), "hono": ("frameworks", "Hono"), "astro": ("frameworks", "Astro"),
    "remix": ("frameworks", "Remix"), "@remix-run/node": ("frameworks", "Remix"), "vite": ("frameworks", "Vite"),
    "django": ("frameworks", "Django"), "fastapi": ("frameworks", "FastAPI"), "flask": ("frameworks", "Flask"),
    "rails": ("frameworks", "Rails"), "laravel/framework": ("frameworks", "Laravel"),
    "spring-boot": ("frameworks", "Spring"), "gin-gonic/gin": ("frameworks", "Gin"),
    # bancos / ORMs
    "pg": ("bancos", "Postgres"), "postgres": ("bancos", "Postgres"), "psycopg2": ("bancos", "Postgres"),
    "psycopg": ("bancos", "Postgres"), "mysql2": ("bancos", "MySQL"), "mysql": ("bancos", "MySQL"),
    "mongoose": ("bancos", "MongoDB"), "mongodb": ("bancos", "MongoDB"), "pymongo": ("bancos", "MongoDB"),
    "redis": ("bancos", "Redis"), "ioredis": ("bancos", "Redis"), "@prisma/client": ("bancos", "Prisma (ORM)"),
    "drizzle-orm": ("bancos", "Drizzle (ORM)"), "sqlalchemy": ("bancos", "SQLAlchemy (ORM)"),
    "better-sqlite3": ("bancos", "SQLite"), "@elastic/elasticsearch": ("bancos", "Elasticsearch"),
    "@supabase/supabase-js": ("vendors", "Supabase"), "firebase": ("vendors", "Firebase"),
    "firebase-admin": ("vendors", "Firebase"),
    # auth
    "@clerk/nextjs": ("vendors", "Clerk"), "@clerk/clerk-react": ("vendors", "Clerk"), "next-auth": ("vendors", "NextAuth/Auth.js"),
    "@auth/core": ("vendors", "Auth.js"), "@auth0/nextjs-auth0": ("vendors", "Auth0"), "better-auth": ("vendors", "Better Auth"),
    "jsonwebtoken": ("vendors", "JWT caseiro (jsonwebtoken)"), "bcrypt": ("vendors", "bcrypt"), "passport": ("vendors", "Passport"),
    # pagamentos
    "stripe": ("vendors", "Stripe"), "@stripe/stripe-js": ("vendors", "Stripe"), "mercadopago": ("vendors", "Mercado Pago"),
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
    # storage / filas
    "@aws-sdk/client-s3": ("vendors", "AWS S3"), "uploadthing": ("vendors", "UploadThing"), "bullmq": ("vendors", "BullMQ"),
    "@upstash/redis": ("vendors", "Upstash"), "@upstash/ratelimit": ("vendors", "Upstash Ratelimit"), "inngest": ("vendors", "Inngest"),
    "@trigger.dev/sdk": ("vendors", "Trigger.dev"), "celery": ("vendors", "Celery"),
}

ARQUIVOS_DE_INFRA = {
    "Dockerfile": "Dockerfile", "docker-compose.yml": "docker-compose", "docker-compose.yaml": "docker-compose",
    "vercel.json": "Vercel", "netlify.toml": "Netlify", "fly.toml": "Fly.io", "railway.json": "Railway",
    "render.yaml": "Render", "wrangler.toml": "Cloudflare Workers", "serverless.yml": "Serverless Framework",
    "firebase.json": "Firebase", "supabase/config.toml": "Supabase (local)", "app.yaml": "Google App Engine",
}
NUVEM_POR_INFRA = {"Vercel": "Vercel", "Netlify": "Netlify", "Fly.io": "Fly.io", "Railway": "Railway", "Render": "Render",
                   "Cloudflare Workers": "Cloudflare", "Firebase": "GCP/Firebase", "Google App Engine": "GCP"}


def caminhos(pasta, nome):
    for c in pasta.rglob(nome):
        partes = c.relative_to(pasta).parts
        if not any(p in IGNORAR or (p.startswith(".") and p != ".github") for p in partes[:-1]):
            yield c


def adicionar(resultado, categoria, nome):
    if nome not in resultado[categoria]:
        resultado[categoria].append(nome)


def ler_dependencias(pasta, resultado):
    for pkg in caminhos(pasta, "package.json"):
        try:
            dados = json.loads(pkg.read_text())
        except (ValueError, OSError):
            continue
        adicionar(resultado, "linguagens", "TypeScript" if (pkg.parent / "tsconfig.json").exists() else "JavaScript")
        deps = {**dados.get("dependencies", {}), **dados.get("devDependencies", {})}
        for nome, versao in deps.items():
            if nome in ASSINATURAS:
                cat, rotulo = ASSINATURAS[nome]
                adicionar(resultado, cat, rotulo)
                resultado["versoes"].setdefault(rotulo, versao)
        resultado["manifestos"].append(str(pkg.relative_to(pasta)))
    for nome_arquivo, linguagem in (("requirements.txt", "Python"), ("pyproject.toml", "Python"), ("Pipfile", "Python")):
        for arq in caminhos(pasta, nome_arquivo):
            adicionar(resultado, "linguagens", linguagem)
            resultado["manifestos"].append(str(arq.relative_to(pasta)))
            texto = arq.read_text(errors="ignore").lower()
            for chave, (cat, rotulo) in ASSINATURAS.items():
                if re.search(rf"(^|[\s\"'\[]){re.escape(chave)}([\s=<>~!\[\"',]|$)", texto, re.M):
                    adicionar(resultado, cat, rotulo)
    simples = {"go.mod": "Go", "Cargo.toml": "Rust", "composer.json": "PHP", "Gemfile": "Ruby",
               "pom.xml": "Java", "build.gradle": "Java/Kotlin", "build.gradle.kts": "Kotlin", "Package.swift": "Swift"}
    for nome_arquivo, linguagem in simples.items():
        for arq in caminhos(pasta, nome_arquivo):
            adicionar(resultado, "linguagens", linguagem)
            resultado["manifestos"].append(str(arq.relative_to(pasta)))
            texto = arq.read_text(errors="ignore")
            for chave, (cat, rotulo) in ASSINATURAS.items():
                if "/" in chave and chave in texto:
                    adicionar(resultado, cat, rotulo)
            if nome_arquivo == "Gemfile" and re.search(r"gem ['\"]rails['\"]", texto):
                adicionar(resultado, "frameworks", "Rails")
    if list(caminhos(pasta, "*.csproj")):
        adicionar(resultado, "linguagens", "C#")


def ler_infra(pasta, resultado):
    for nome, rotulo in ARQUIVOS_DE_INFRA.items():
        if (pasta / nome).exists():
            adicionar(resultado, "infra_files", nome)
            if rotulo in NUVEM_POR_INFRA:
                adicionar(resultado, "cloud", NUVEM_POR_INFRA[rotulo])
    for pasta_infra, rotulo in ((".github/workflows", "GitHub Actions"), ("terraform", "Terraform"),
                                ("infra", "infra/"), ("k8s", "Kubernetes"), ("helm", "Helm"), ("pulumi", "Pulumi")):
        if (pasta / pasta_infra).is_dir():
            adicionar(resultado, "infra_files", pasta_infra + "/")
    if list(caminhos(pasta, "*.tf")):
        adicionar(resultado, "infra_files", "*.tf (Terraform)")
    if (pasta / ".gitlab-ci.yml").exists():
        adicionar(resultado, "infra_files", ".gitlab-ci.yml")
    if "Supabase" in resultado["vendors"]:
        adicionar(resultado, "bancos", "Postgres (Supabase)")
    envs = [e.name for e in pasta.glob(".env*")]
    resultado["arquivos_env"] = envs
    texto_envs = " ".join(e.read_text(errors="ignore") for e in pasta.glob(".env*.example"))
    for marcador, nuvem in (("AWS_", "AWS"), ("GOOGLE_CLOUD", "GCP"), ("AZURE_", "Azure"), ("CLOUDFLARE_", "Cloudflare")):
        if marcador in texto_envs:
            adicionar(resultado, "cloud", nuvem)


def sinais_de_superficie(pasta, resultado):
    """Pistas de onde estão as superfícies sensíveis (para escolher foco e montar a ficha do MODO C)."""
    padroes = {
        "checkout/pagamento": r"(checkout|payment|pagamento|cobranca|webhook)",
        "cupom": r"(coupon|cupom|discount|desconto|promo)",
        "login/auth": r"(login|signin|sign-in|signup|cadastro|(^|/)auth)",
        "admin": r"(^|/)admin",
        "upload": r"(upload|avatar|attachment|anexo)",
        "ia/llm": r"(prompt|completion|chat|llm|openai|anthropic)",
    }
    achados = {k: [] for k in padroes}
    for arq in pasta.rglob("*"):
        rel = arq.relative_to(pasta)
        if any(p in IGNORAR or p.startswith(".") for p in rel.parts[:-1]) or "test" in str(rel).lower() \
                or not arq.is_file() or arq.suffix not in {
                ".ts", ".tsx", ".js", ".jsx", ".py", ".rb", ".php", ".go", ".vue", ".svelte"}:
            continue
        for chave, rx in padroes.items():
            if re.search(rx, str(rel), re.I) and len(achados[chave]) < 15:
                achados[chave].append(str(rel))
    resultado["superficies"] = {k: v for k, v in achados.items() if v}


def detectar(pasta):
    pasta = Path(pasta).expanduser().resolve()
    resultado = {"projeto_root": str(pasta), "linguagens": [], "frameworks": [], "bancos": [], "cloud": [],
                 "infra_files": [], "vendors": [], "versoes": {}, "manifestos": []}
    ler_dependencias(pasta, resultado)
    ler_infra(pasta, resultado)
    sinais_de_superficie(pasta, resultado)
    return resultado


def para_yaml(d, nivel=0):
    linhas, recuo = [], "  " * nivel
    for k, v in d.items():
        if isinstance(v, dict):
            linhas.append(f"{recuo}{k}:")
            linhas.append(para_yaml(v, nivel + 1) if v else f"{recuo}  {{}}")
        elif isinstance(v, list):
            linhas.append(f"{recuo}{k}: [{', '.join(str(x) for x in v)}]")
        else:
            linhas.append(f"{recuo}{k}: {v}")
    return "\n".join(linhas)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    r = detectar(sys.argv[1])
    print(para_yaml(r) if "--yaml" in sys.argv else json.dumps(r, ensure_ascii=False, indent=2))
