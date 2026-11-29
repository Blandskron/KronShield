# Runbook Operativo para Agentes

## 1. Entorno local de desarrollo

```bash
# Instalar dependencias Python bloqueadas
uv sync --locked --no-editable --extra api --extra postgres

# Instalar dependencias Frontend
npm --prefix frontend ci
```

## 2. Piloto completo en Docker Compose

```bash
docker compose up --build -d --wait
docker compose exec -T api cat /run/pilot/bootstrap
docker compose run --rm --no-deps cli status
```

- Web local: `http://localhost:8080`
- Salud y disponibilidad: `/api/v1/health` y `/api/v1/ready` (verifica conexión PostgreSQL y `SCHEMA_REVISION` de Alembic).

## 3. Mantenimiento y recuperación

- Purga unificada de retención (`legal_hold` respetado):
  ```bash
  docker compose run --rm --no-deps -T migrate python deploy/pilot.py sweep-all
  ```
- Exportación de tombstones DSAR para respaldos:
  ```bash
  docker compose run --rm --no-deps -T migrate python deploy/pilot.py export-tombstones
  ```
- Paquete forense de incidentes:
  ```bash
  docker compose run --rm --no-deps -T migrate python deploy/pilot.py export-incident-bundle <ORG_UUID>
  ```
- Referencia operativa completa: [docs/OPERATIONS.md](../OPERATIONS.md).
