FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54 AS web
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

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS python
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:$PATH" UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.12.8
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-editable --no-install-project --extra api --extra postgres
COPY backend/kronshield/ backend/kronshield/
COPY backend/migrations/ backend/migrations/
COPY backend/alembic.ini backend/alembic.ini
COPY deploy/pilot.py deploy/pilot.py
RUN uv sync --locked --no-dev --no-editable --extra api --extra postgres \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home app
USER 10001:10001
