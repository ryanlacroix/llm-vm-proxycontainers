# web-egressproxy: standard library only, so the image is just Python plus one file.
FROM python:3.12-alpine

# Run as an unprivileged user — this proxy injects no credentials, but it is
# the one process deciding where the VM's web traffic may go; keep it minimal.
RUN addgroup -S proxy && adduser -S -H -G proxy proxy

WORKDIR /app
COPY --chown=proxy:proxy proxy.py /app/proxy.py

USER proxy
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4)"]

ENTRYPOINT ["python", "-u", "proxy.py"]
