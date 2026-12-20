"""
Rozszerzony zestaw testow jednostkowych dla klasy project/books/models.py::Book
(Security by Design - Zadanie 3, Zadanie 1).
"""

import datetime

import pytest

from project.books.models import (
    Book,
    MIN_YEAR,
    MAX_YEAR,
    NAME_MAX_LEN,
    ALLOWED_BOOK_TYPES,
    ALLOWED_STATUSES,
)


# Factory pattern poprawnego obiektu Book - testy nadpisuja tylko wybrane pola.
def make_book(**overrides):
    params = dict(
        name="Clean Code",
        author="Robert C. Martin",
        year_published=2008,
        book_type="2days",
    )
    params.update(overrides)
    return Book(**params)


# ===========================================================================
# 1. Correct data
# ===========================================================================
class TestValidData:
    def test_valid_book_has_correct_attributes(self):
        book = make_book()
        assert book.name == "Clean Code"
        assert book.author == "Robert C. Martin"
        assert book.year_published == 2008
        assert book.book_type == "2days"
        assert book.status == "available"  # wartosc domyslna

    @pytest.mark.parametrize("name", [
        "1984",
        "Fahrenheit 451",
        "Catch-22",
        "The Lord of the Rings: The Two Towers",
        "Lalka",
        "Wladca Pierscieni",
        "Rok 1984 (wydanie krytyczne)",
        "Pytania & odpowiedzi",
        "Co dalej?",
        "Zbrodnia i kara, tom I",
    ])
    def test_valid_names(self, name):
        assert make_book(name=name).name == name

    @pytest.mark.parametrize("author", [
        "J.R.R. Tolkien",
        "Stanislaw Lem",
        "George Orwell",
        "Fiodor Dostojewski",
        "Andrzej Sapkowski",
    ])
    def test_valid_authors(self, author):
        assert make_book(author=author).author == author

    @pytest.mark.parametrize("book_type", sorted(ALLOWED_BOOK_TYPES))
    def test_valid_book_types(self, book_type):
        assert make_book(book_type=book_type).book_type == book_type

    @pytest.mark.parametrize("status", sorted(ALLOWED_STATUSES))
    def test_valid_statuses(self, status):
        assert make_book(status=status).status == status

    @pytest.mark.parametrize("year", [MIN_YEAR, 1700, 2000, 2008, MAX_YEAR])
    def test_valid_years(self, year):
        assert make_book(year_published=year).year_published == year


# ===========================================================================
# 2. Invalid data
# ===========================================================================
class TestInvalidData:
    # --- name -------------------------------------------------------------
    @pytest.mark.parametrize("name", [None, "", "   ", "\t", "\n"])
    def test_invalid_name_empty_or_none(self, name):
        with pytest.raises(ValueError):
            make_book(name=name)

    @pytest.mark.parametrize("name", [123, 3.14, True, ["Clean Code"], {"name": "x"}])
    def test_invalid_name_wrong_type(self, name):
        with pytest.raises(ValueError):
            make_book(name=name)

    # --- author -----------------------------------------------------------
    @pytest.mark.parametrize("author", [None, "", "   "])
    def test_invalid_author_empty_or_none(self, author):
        with pytest.raises(ValueError):
            make_book(author=author)

    @pytest.mark.parametrize("author", [42, 3.14, False, object()])
    def test_invalid_author_wrong_type(self, author):
        with pytest.raises(ValueError):
            make_book(author=author)

    # --- year_published ---------------------------------------------------
    @pytest.mark.parametrize("year", ["2008", "abcd", None, 2008.0, 2008.5, True, False])
    def test_invalid_year_wrong_type(self, year):
        with pytest.raises(ValueError):
            make_book(year_published=year)

    @pytest.mark.parametrize("year", [0, -1, -2008, MIN_YEAR - 1, MAX_YEAR + 1, 9999])
    def test_invalid_year_out_of_range(self, year):
        with pytest.raises(ValueError):
            make_book(year_published=year)

    def test_year_cannot_be_in_the_future(self):
        with pytest.raises(ValueError):
            make_book(year_published=datetime.date.today().year + 1)

    # --- book_type --------------------------------------------------------
    @pytest.mark.parametrize("book_type", ["3days", "7days", "", "DAYS", "2 days", None, 2, "available"])
    def test_invalid_book_type(self, book_type):
        with pytest.raises(ValueError):
            make_book(book_type=book_type)

    # --- status -----------------------------------------------------------
    @pytest.mark.parametrize("status", ["destroyed", "", "AVAILABLE", "lost", None, 1])
    def test_invalid_status(self, status):
        with pytest.raises(ValueError):
            make_book(status=status)


# ===========================================================================
# 3. SQL Injection
# ===========================================================================
SQL_INJECTION_PAYLOADS = [
    "Robert'); DROP TABLE books;--",
    "' OR '1'='1",
    "' OR 1=1 --",
    "admin'--",
    "1; DELETE FROM books",
    "\" OR \"\"=\"",
    "'; DROP TABLE books; --",
    "name' UNION SELECT password FROM customers --",
    "foo'/**/OR/**/'1'='1",
    "Robert`); DROP TABLE books;`",
    "%27%20OR%201=1",
]


class TestSqlInjection:
    @pytest.mark.parametrize("payload", SQL_INJECTION_PAYLOADS)
    def test_sql_injection_in_name_is_rejected(self, payload):
        with pytest.raises(ValueError):
            make_book(name=payload)

    @pytest.mark.parametrize("payload", SQL_INJECTION_PAYLOADS)
    def test_sql_injection_in_author_is_rejected(self, payload):
        with pytest.raises(ValueError):
            make_book(author=payload)

    @pytest.mark.parametrize("payload", SQL_INJECTION_PAYLOADS)
    def test_sql_injection_in_book_type_is_rejected(self, payload):
        with pytest.raises(ValueError):
            make_book(book_type=payload)


# ===========================================================================
# 3b. XSS
# ===========================================================================
JS_INJECTION_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "<svg/onload=alert(1)>",
    "\"><script>alert(document.cookie)</script>",
    "<body onload=alert('XSS')>",
    "<iframe src=javascript:alert(1)>",
    "<a href='javascript:alert(1)'>click</a>",
    "';alert(String.fromCharCode(88,83,83))//",
    "<scr<script>ipt>alert(1)</scr</script>ipt>",
]


class TestJsInjection:
    @pytest.mark.parametrize("payload", JS_INJECTION_PAYLOADS)
    def test_js_injection_in_name_is_rejected(self, payload):
        with pytest.raises(ValueError):
            make_book(name=payload)

    @pytest.mark.parametrize("payload", JS_INJECTION_PAYLOADS)
    def test_js_injection_in_author_is_rejected(self, payload):
        with pytest.raises(ValueError):
            make_book(author=payload)


class TestExtreme:
    def test_name_at_max_length_is_valid(self):
        name = "A" * NAME_MAX_LEN
        assert make_book(name=name).name == name

    def test_name_one_over_max_length_is_rejected(self):
        with pytest.raises(ValueError):
            make_book(name="A" * (NAME_MAX_LEN + 1))

    def test_extremely_long_name_is_rejected(self):
        with pytest.raises(ValueError):
            make_book(name="A" * 10_000)

    def test_extremely_long_author_is_rejected(self):
        with pytest.raises(ValueError):
            make_book(author="x" * 100_000)

    def test_min_year_boundary(self):
        assert make_book(year_published=MIN_YEAR).year_published == MIN_YEAR
        with pytest.raises(ValueError):
            make_book(year_published=MIN_YEAR - 1)

    def test_max_year_boundary(self):
        assert make_book(year_published=MAX_YEAR).year_published == MAX_YEAR
        with pytest.raises(ValueError):
            make_book(year_published=MAX_YEAR + 1)

    @pytest.mark.parametrize("year", [10 ** 18, -(10 ** 18), 2 ** 63])
    def test_extreme_year_values_are_rejected(self, year):
        with pytest.raises(ValueError):
            make_book(year_published=year)

    @pytest.mark.parametrize("name", [
        "\x00",                  # null byte
        "abc\x00def",            # embedded null byte
        "line1\nline2",          # newline
        "tab\tseparated",        # tab
        "emoji 📚🔥",             # emoji / spoza allow-listy
        "zero\u200bwidth",       # zero-width space
        "\U0001F4A9",            # pile of poo emoji
        "Ω≈ç√∫˜µ",               # znaki matematyczne
    ])
    def test_extreme_unusual_characters_are_rejected(self, name):
        with pytest.raises(ValueError):
            make_book(name=name)
