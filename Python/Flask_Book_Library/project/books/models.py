from project import db, app
from sqlalchemy.orm import validates
import datetime
import re


# ---------------------------------------------------------------------------
# Input validation configuration (Security by Design - allow-list approach).
#
# The original model accepted *any* value, so SQL-injection / XSS payloads and
# nonsensical data were persisted verbatim. The validators below reject input
# at the model layer, before it ever reaches the database.
# ---------------------------------------------------------------------------
NAME_MAX_LEN = 64
AUTHOR_MAX_LEN = 64

MIN_YEAR = 1450                       # roughly the invention of the printing press
MAX_YEAR = datetime.date.today().year  # a book cannot be published in the future

ALLOWED_BOOK_TYPES = {'2days', '5days', '10days'}
ALLOWED_STATUSES = {'available', 'borrowed', 'loaned', 'returned'}

# Allow-list for free-text fields: letters (incl. Polish diacritics), digits,
# spaces and a handful of safe punctuation marks. Everything else - quotes,
# ; < > = / \ ` % _ * # and friends used in SQLi / XSS - is rejected.
_TEXT_ALLOWED = re.compile(r"^[0-9A-Za-ząćęłńóśźżĄĆĘŁŃÓŚŹŻ .,:&!?()\-]+$")

# Extra deny-list for malicious sequences that could slip past the allow-list.
_FORBIDDEN_SUBSTRINGS = ('--', 'javascript:')


def _validate_text(field, value, max_len):
    """Validate a free-text field (name, author). Raises ValueError on bad input."""
    if value is None:
        raise ValueError(f"{field} is required and cannot be None")
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string, got {type(value).__name__}")
    if value.strip() == '':
        raise ValueError(f"{field} cannot be empty or whitespace only")
    if len(value) > max_len:
        raise ValueError(f"{field} must be at most {max_len} characters (got {len(value)})")
    lowered = value.lower()
    for bad in _FORBIDDEN_SUBSTRINGS:
        if bad in lowered:
            raise ValueError(f"{field} contains a forbidden sequence: {bad!r}")
    if not _TEXT_ALLOWED.match(value):
        raise ValueError(
            f"{field} contains illegal characters (possible SQL/JS injection attempt)"
        )
    return value


# Book model
class Book(db.Model):
    __tablename__ = 'books'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, index=True)
    author = db.Column(db.String(64))
    year_published = db.Column(db.Integer)
    book_type = db.Column(db.String(20))
    status = db.Column(db.String(20), default='available')

    def __init__(self, name, author, year_published, book_type, status='available'):
        self.name = name
        self.author = author
        self.year_published = year_published
        self.book_type = book_type
        self.status = status

    # --- Validators (fire on attribute assignment, incl. __init__) -----------
    # SQLAlchemy skips these when loading existing rows from the DB, so legacy
    # data still loads, but every new/edited value is validated.
    @validates('name')
    def validate_name(self, key, value):
        return _validate_text('name', value, NAME_MAX_LEN)

    @validates('author')
    def validate_author(self, key, value):
        return _validate_text('author', value, AUTHOR_MAX_LEN)

    @validates('year_published')
    def validate_year_published(self, key, value):
        # bool is a subclass of int - reject it explicitly.
        if isinstance(value, bool):
            raise ValueError("year_published must be an integer, not a boolean")
        if not isinstance(value, int):
            raise ValueError(
                f"year_published must be an integer, got {type(value).__name__}"
            )
        if value < MIN_YEAR or value > MAX_YEAR:
            raise ValueError(
                f"year_published must be between {MIN_YEAR} and {MAX_YEAR} (got {value})"
            )
        return value

    @validates('book_type')
    def validate_book_type(self, key, value):
        if not isinstance(value, str):
            raise ValueError(f"book_type must be a string, got {type(value).__name__}")
        if value not in ALLOWED_BOOK_TYPES:
            raise ValueError(f"book_type must be one of {sorted(ALLOWED_BOOK_TYPES)}")
        return value

    @validates('status')
    def validate_status(self, key, value):
        if not isinstance(value, str):
            raise ValueError(f"status must be a string, got {type(value).__name__}")
        if value not in ALLOWED_STATUSES:
            raise ValueError(f"status must be one of {sorted(ALLOWED_STATUSES)}")
        return value

    def __repr__(self):
        return f"Book(ID: {self.id}, Name: {self.name}, Author: {self.author}, Year Published: {self.year_published}, Type: {self.book_type}, Status: {self.status})"


with app.app_context():
    db.create_all()
