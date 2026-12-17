# This fork's server and web builds on top of the official image.
# The digest is pinned so that the database migrations always match.
FROM ghcr.io/toeverything/affine@sha256:5a2bb88a071f5aaf716e1c29a7c2327a891ece4ae7d5ed4a4a975ece4e69c0e3

COPY main.js /app/dist/main.js
COPY static/ /app/static/
