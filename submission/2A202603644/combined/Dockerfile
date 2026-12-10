# Image cho cột "srt + container": srt chạy BÊN TRONG container có giới hạn.
FROM python:3.11-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bubblewrap socat ripgrep nodejs npm ca-certificates \
 && npm install -g @anthropic-ai/sandbox-runtime@0.0.83 \
 && rm -rf /var/lib/apt/lists/* /root/.npm
