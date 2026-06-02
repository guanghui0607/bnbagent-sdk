FROM public.ecr.aws/docker/library/python:3.12-slim

WORKDIR /app

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY agent.py server.py /app/

EXPOSE 8080
CMD ["python", "server.py"]
