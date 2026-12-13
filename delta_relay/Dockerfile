FROM python:3.12-alpine
RUN apk add --no-cache ca-certificates openssl \
    && pip install --no-cache-dir "paho-mqtt>=2,<3"
COPY relay.py provision.py /
CMD ["python3", "-u", "/relay.py"]
