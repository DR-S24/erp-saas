# ERP SaaS (nombre comercial pendiente)

React, TypeScript, Vite, Tailwind CSS y Supabase.

## Requisitos (Windows)
Node.js 26 LTS (versión fijada en `.nvmrc`), Git y Visual Studio Code.

## Instalación
En VS Code: **Archivo → Abrir carpeta** (`erp-saas`) y **Terminal → Nueva terminal** (Command Prompt).

    node -v
    npm install
    copy .env.example .env.local

Si npm avisa que falta autorizar el script de esbuild, revisa que sea solo ese y ejecuta `npm install-scripts approve esbuild` y `npm rebuild esbuild`.

En `.env.local` pon la URL y la clave **publishable** del proyecto Supabase del SaaS. Nunca uses `sb_secret_` ni `service_role`.

    npm run dev

Abre http://localhost:5173. Esperado: Autenticación, Confirmación de correo y Base de datos en "Correcto".

## Comandos
| Comando | Uso |
|---|---|
| `npm run dev` | Desarrollo |
| `npm run lint` | ESLint |
| `npm run typecheck` | TypeScript |
| `npm test` | Vitest |
| `npm run build` | Compilar en `dist/` |
| `npm run preview` | Ver la compilación |
| `npm run check` | Lint, pruebas y compilación |

## GitHub
Ejecuta `npm run check` antes. Crea en github.com un repositorio **privado y vacío**.

    git init -b main
    git add .
    git status
    git commit -m "chore: set up frontend infrastructure"
    git remote add origin https://github.com/TU-USUARIO/erp-saas.git
    git push -u origin main
    git switch -c develop
    git push -u origin develop

En `git status` no debe aparecer `.env.local`. Sí debe subirse `package-lock.json`.

## Netlify (opcional en esta fase)
**Add new project → Import from Git**. `netlify.toml` ya define la compilación. Agrega las dos variables `VITE_` en las variables de entorno del sitio y despliega.

## Base de datos
0001 y 0002 están ejecutadas y no se editan. Todo cambio va en una migración nueva.
