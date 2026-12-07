FROM python:3.11-slim

WORKDIR /app
COPY services/attacker_sim/simulator.py /app/simulator.py

EXPOSE 8090
CMD ["python3", "-u", "/app/simulator.py"]
