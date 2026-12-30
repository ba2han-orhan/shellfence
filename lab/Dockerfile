FROM node:22-bookworm-slim AS lab
RUN apt-get update && apt-get install -y --no-install-recommends python3 git curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN mkdir /lab /login && chown node:node /lab /login
ENV SHELLFENCE_LAB=1 PYTHONDONTWRITEBYTECODE=1
USER node
WORKDIR /lab
ENTRYPOINT ["python3", "/shellfence/lab/ab.py"]

FROM lab AS agent
USER root
RUN npm install -g @anthropic-ai/claude-code
USER node
