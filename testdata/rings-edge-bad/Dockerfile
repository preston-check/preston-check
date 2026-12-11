FROM python:3.13-slim
ENV FORWARDED_ALLOW_IPS=*
CMD ["uvicorn", "app:app", "--forwarded-allow-ips", "*"]
