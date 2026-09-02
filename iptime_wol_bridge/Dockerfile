FROM python:3.13-alpine

ARG BUILD_VERSION="0.1.5"
ARG BUILD_ARCH="amd64"

LABEL \
  io.hass.version="${BUILD_VERSION}" \
  io.hass.type="app" \
  io.hass.arch="${BUILD_ARCH}"

WORKDIR /app

COPY requirements.txt ./
RUN apk add --no-cache su-exec \
    && pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY run.sh /run.sh
RUN chmod 0755 /run.sh

EXPOSE 8787

CMD ["/run.sh"]
