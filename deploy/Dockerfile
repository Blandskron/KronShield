FROM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts frontend/playwright.config.ts ./
COPY frontend/src/ ./src/
COPY frontend/public/ ./public/
COPY frontend/tests/ ./tests/
RUN npm run build

FROM nginxinc/nginx-unprivileged:alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e AS gateway
COPY deploy/gateway.conf /etc/nginx/conf.d/default.conf
COPY --from=web /web/dist/ /usr/share/nginx/html/

FROM python:3.10-slim@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d AS python
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:$PATH" UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.12.8
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-editable --no-install-project --extra api --extra postgres
COPY backend/adapters/ backend/adapters/
COPY backend/application/ backend/application/
COPY backend/cli/ backend/cli/
COPY backend/core/ backend/core/
COPY backend/domain/ backend/domain/
COPY backend/gpt/ backend/gpt/
COPY backend/infra/ backend/infra/
COPY backend/reports/ backend/reports/
COPY backend/migrations/ backend/migrations/
COPY backend/alembic.ini backend/alembic.ini
COPY deploy/pilot.py deploy/pilot.py
RUN uv sync --locked --no-dev --no-editable --extra api --extra postgres \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home app
USER 10001:10001
