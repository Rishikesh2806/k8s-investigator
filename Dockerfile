# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Multi-stage build: uv and its cache stay in the builder stage; the runtime
# image only gets the finished virtualenv and the app code.
# Both stages must use the same base image, because the venv's python points
# at the base image's interpreter.
ARG PYTHON_IMAGE=python:3.12-slim

# ---- builder: resolve and install dependencies -------------------------
FROM ${PYTHON_IMAGE} AS builder

COPY --from=ghcr.io/astral-sh/uv:0.8.13 /uv /bin/

# copy: the venv must not hardlink into the (discarded) uv cache.
# never: use the base image's python so the venv works in the runtime stage.
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /code

# Dependencies first, in their own layer, so code changes don't reinstall them.
COPY ./pyproject.toml ./README.md ./uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

COPY ./app ./app
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev

# ---- runtime: only what the agent needs to run -------------------------
FROM ${PYTHON_IMAGE}

RUN useradd --create-home --uid 10001 appuser

WORKDIR /code

COPY --from=builder /code/.venv /code/.venv
COPY ./app ./app

ENV PATH="/code/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ARG AGENT_VERSION=0.0.0
ENV AGENT_VERSION=${AGENT_VERSION}

USER appuser

EXPOSE 8080

CMD ["uvicorn", "app.fast_api_app:app", "--host", "0.0.0.0", "--port", "8080"]
