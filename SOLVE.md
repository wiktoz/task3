# Security by Design – Zadanie 3 – rozwiązanie

## Zadanie 1 – rozszerzony zestaw testów jednostkowych

**Wariant:** Python (Flask Book Library)
**Wybrana klasa:** `project/books/models.py::Book`

### Co zostało zrobione
1. Do modelu `Book` dodano walidację danych wejściowych (podejście *allow-list*,
   z użyciem dekoratora SQLAlchemy `@validates`):
   - `name`, `author` – muszą być niepustym tekstem, maks. 64 znaki, dozwolone są
     tylko litery (również polskie), cyfry, spacje i bezpieczne znaki interpunkcyjne;
     cudzysłowy, `; < > = / \` oraz sekwencje `--`, `javascript:` są odrzucane
     (blokada SQLi / XSS),
   - `year_published` – musi być liczbą całkowitą z zakresu `1450 .. bieżący rok`
     (książka nie może być wydana w przyszłości); `bool`, `float`, `str` są odrzucane,
   - `book_type` – tylko `2days` / `5days` / `10days`,
   - `status` – tylko `available` / `borrowed` / `loaned` / `returned`.

2. Zestaw testów: `Python/Flask_Book_Library/tests/test_book_model.py`
   (143 przypadki testowe, `pytest`), obejmujący:
   - **poprawne dane** – prawidłowe tytuły, autorzy, lata, typy i statusy,
   - **niepoprawne dane** – `None`, pusty tekst, zły typ, wartości poza zakresem,
     niedozwolone `book_type` / `status`,
   - **wstrzyknięcie SQL** – np. `Robert'); DROP TABLE books;--`, `' OR '1'='1`,
     `UNION SELECT ...` (dla pól `name`, `author`, `book_type`),
   - **wstrzyknięcie JavaScript / XSS** – np. `<script>alert('XSS')</script>`,
     `<img src=x onerror=alert(1)>`, `javascript:alert(1)`,
   - **testy ekstremalne** – wartości graniczne długości (64 vs 65 znaków),
     bardzo długie ciągi (10 000+ znaków), skrajne lata (`10**18`, `2**63`),
     bajt zerowy, znaki sterujące, emoji, znaki zero-width.

3. Zmodyfikowano `Python/Flask_Book_Library/Dockerfile` – przed uruchomieniem
   aplikacji wykonywane są testy:
   ```dockerfile
   RUN pip install --no-cache-dir pytest==7.4.4
   RUN python -m pytest tests/ -v
   ```
   Jeśli którykolwiek test zakończy się niepowodzeniem, krok `RUN` zwraca kod != 0
   i `docker build` zostaje przerwany (obraz nie powstaje).

### Weryfikacja
```shell
cd Python/Flask_Book_Library
docker build -t flask-book-library .
# => "143 passed" + obraz zbudowany poprawnie
```
Sprawdzenie bramki: dodanie testu kończącego się `assert False` powoduje
przerwanie budowy na kroku `RUN python -m pytest tests/ -v`
(`ERROR: failed to build ... exit code: 1`).

---

## Zadanie 2 – JWT (`alg: none`) – podatność i poprawka

### Atak
- `POST https://127.0.0.1/jwt` z `{"attack": "none"}` → token HS256 dla użytkownika `Bob`.
- Token JWT składa się z 3 części `header.payload.signature` (base64url), które można
  edytować niezależnie.
- Modyfikacja:
  - nagłówek → `{"alg":"none", ...}`,
  - payload → zmiana `"account":"Bob"` na `"account":"administrator"` oraz `"role":"Admin"`,
  - podpis usunięty (pozostawiona końcowa kropka `.`).
- Tak spreparowany token wysłany na `POST /jwt/none` w polu `jwt_token` → odpowiedź:
  `"message": "Congrats!! You've solved the JWT challenge!!"` (patrz screen poniżej).

![alt text](images/jwt_solved.png)

### Podatność
W `JWT/jwt-signature-apis-challenges/app.js` (endpoint `/jwt/none`) serwer
akceptował algorytm `none` i weryfikował token z pustym kluczem:
```js
} else if (jwt_b64_dec.header.alg == 'none') {
  secret_key = '';
}
JWT.verify(jwt_token, secret_key, { algorithms: ['none', 'HS256'], ... });
```
Pozwalało to podpisać dowolny payload „algorytmem” `none` (brak podpisu).

### Poprawka
Usunięto obsługę algorytmu `none` i pozostawiono wyłącznie `HS256`:
```js
if (jwt_b64_dec.header.alg == 'HS256') {
  secret_key = '885ae2060fbedcfb491c5e8aafc92cab5a8057b3d4c39655acce9d4f09280a20';
}
JWT.verify(jwt_token, secret_key, { algorithms: ['HS256'], ... });
```
Po zmianie token `alg: none` jest odrzucany (`invalid signature` / `invalid algorithm`).

### Weryfikacja
```shell
cd JWT
docker build -t jwt --platform linux/amd64 .
docker run -it -p 443:443 jwt
```

![alt text](images/jwt_no_alg.png)
