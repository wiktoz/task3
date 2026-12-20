# Używamy oficjalnego obrazu Pythona
FROM python:3.9-slim

# Ustawiamy katalog roboczy w kontenerze
WORKDIR /app

# Kopiujemy pliki projektu do kontenera
COPY . .
ENV FLASK_ENV=development
ENV PASSWORD=1qaz@WSX
# Instalujemy zależności
RUN pip install --no-cache-dir -r requirements.txt

# --- Security by Design: uruchomienie testow jednostkowych podczas budowy ---
# Jesli ktorykolwiek test sie nie powiedzie, komenda `pytest` zwroci kod != 0,
# krok RUN zakonczy sie bledem i cala operacja `docker build` zostanie przerwana
# (obraz NIE zostanie zbudowany).
RUN pip install --no-cache-dir pytest==7.4.4
RUN python -m pytest tests/ -v

# Ustawiamy zmienną środowiskową, aby Flask wiedział, jak uruchomić aplikację
ENV FLASK_APP=app.py
ENV FLASK_RUN_HOST=0.0.0.0

# Expose the port the app runs on
EXPOSE 5000

# Uruchamiamy aplikację
CMD ["flask", "run"]