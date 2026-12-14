# MiBankLab — imagen para correr el laboratorio en un contenedor.
# Uso:
#   docker build -t mibanklab .
#   docker run --rm -p 8001:8001 mibanklab
# Luego abre http://localhost:8001/
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

EXPOSE 8001

# Nota: laboratorio vulnerable a propósito. Solo para uso local / entornos controlados.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
