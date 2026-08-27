FROM python:3.13-alpine

ARG BUILD_VERSION="0.1.0"
ARG BUILD_ARCH="amd64"

LABEL \
  io.hass.version="${BUILD_VERSION}" \
  io.hass.type="app" \
  io.hass.arch="${BUILD_ARCH}"

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

USER nobody
EXPOSE 8787

CMD ["python", "-m", "app.main"]
