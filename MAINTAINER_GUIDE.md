# Guía de mantenimiento — Attack Surface Lens

Guía práctica en español para mantener **Attack Surface Lens** al día sin necesidad de programar a tiempo completo.

## 1. Resumen rápido del proyecto

- **Qué es:** aplicación web en Next.js (App Router + TypeScript + Tailwind) que evalúa la postura pública de seguridad de un dominio (subdominios, DNS, correo, cabeceras HTTPS y TLS) sin base de datos ni claves de API.
- **Costo de hosting:** $0/mes en el plan Hobby de Vercel.
- **URL pública:** [https://attack-surface-lens.vercel.app/](https://attack-surface-lens.vercel.app/)
- **Explicación técnica de módulos y seguridad SSRF:** ver [APRENDIZAJE_Y_ARQUITECTURA.md](APRENDIZAJE_Y_ARQUITECTURA.md).

## 2. Requisitos y ejecución local

Solo necesitás **Node.js 24** (la misma versión que usa GitHub Actions) y `npm`.

```sh
git clone https://github.com/doradofernandomatias-sudo/attack-surface-lens.git
cd attack-surface-lens
npm ci
npm run dev
```

Abrí `http://localhost:3000`. No hacen falta archivos `.env`, tokens ni base de datos.

### Con Docker (alternativa sin instalar Node.js)

```sh
docker compose up --build
```

Para frenarlo:

```sh
docker compose down
```

## 3. Comprobaciones antes de subir cambios

Antes de abrir un Pull Request o aceptar uno de Dependabot, ejecutá:

```sh
npm run lint
npm test
npm run build
npm audit --audit-level=high
```

Si los cuatro comandos terminan sin errores, el código está listo para subir.

## 4. Seguridad y automatización en GitHub (CI/CD)

Cada PR y cada push a `main` ejecuta automáticamente:

| Workflow / Archivo | Qué verifica |
| --- | --- |
| `.github/workflows/ci.yml` (`quality`) | `npm run lint`, `npm test`, `npm run build` y `npm audit --audit-level=high`. |
| `.github/workflows/ci.yml` (`secrets`) | Escaneo de secretos con `gitleaks` sobre todo el historial Git. |
| `.github/workflows/ci.yml` (`docker`) | Verifica que el `Dockerfile` de producción construya sin errores. |
| `.github/workflows/codeql.yml` | Análisis estático de seguridad (CodeQL `security-extended`) en PRs, pushes a `main` y todos los lunes. |
| `.github/dependabot.yml` | Abre PRs semanales para mantener actualizados los paquetes de `npm` y las acciones de GitHub. |

## 5. Cómo mantener el repo al día

### Actualizar dependencias (Dependabot)
1. Cada semana, si hay actualizaciones, Dependabot abrirá un PR automático.
2. Esperá a que todos los checks de GitHub Actions (`quality`, `secrets`, `docker`, `CodeQL`) estén en verde.
3. Si es una actualización menor o de seguridad (`patch`/`minor`), podés hacer **Squash and merge** directamente.
4. Si es una actualización mayor (`major`, por ejemplo `next` o `eslint`), probá primero localmente con `npm ci && npm test && npm run build`.

### Revisar vulnerabilidades manualmente
```sh
npm audit
```
Si aparece alguna vulnerabilidad alta o crítica:
```sh
npm audit fix
npm test
npm run build
```
Si `npm audit fix` cambia `package-lock.json`, subilo por PR.

### Dónde tocar si querés ajustar reglas
- **Cabeceras de seguridad de la propia app:** `next.config.ts` (`SECURITY_HEADERS`). Hay un test en `tests/api.test.ts` que garantiza que la app obtenga 100/100 al auditarse a sí misma.
- **Límite de solicitudes y caché de `/api/scan`:** `src/app/api/scan/route.ts` (10 req/min por IP, caché de 10 minutos, máximo 100 entradas).
- **Selectores DKIM revisados:** `DKIM_SELECTORS` en `src/lib/modules/email.ts`.
- **Pesos del puntaje de riesgo y cortes A–F:** `src/lib/scoring/index.ts`.
- **Validación SSRF / IPs privadas:** `src/lib/validate/domain.ts`, `src/lib/validate/ip.ts` y `src/lib/validate/resolve.ts`. Nunca reemplaces la conexión directa a la IP validada por un `fetch` al nombre del dominio.

## 6. Deploy en Vercel

- Cada merge a `main` despliega automáticamente en Vercel (plan Hobby, $0/mes).
- `next.config.ts` solo activa `output: "standalone"` cuando `DOCKER_BUILD=1`, así que los despliegues en Vercel no se ven afectados por la configuración de Docker.
- Después de un deploy importante, verificá que `https://attack-surface-lens.vercel.app/` cargue y probá el botón **Cargar escaneo de ejemplo (Demo)** y un dominio real (por ejemplo `example.com` o el propio `attack-surface-lens.vercel.app`).

## 7. Problemas frecuentes

- **Subdominios lentos o con "Cert Spotter fallback":** es normal cuando `crt.sh` está lento o caído; el módulo cambia automáticamente a Cert Spotter (primera página sin API key) y no bloquea el resto del informe.
- **Error `429 Too many requests` al probar mucho seguido:** el límite es de 10 escaneos por minuto por IP; esperá el tiempo indicado en `Retry-After` (máximo 60 segundos).
- **Falla `gitleaks` en CI:** significa que se detectó un posible token o secreto en un commit. No ignores el fallo: revocá la credencial y removela del historial antes de hacer merge.
