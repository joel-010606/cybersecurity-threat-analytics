"""Export the flat SQL views to CSV so Power BI can refresh from a folder (or use ODBC directly)."""
import config
from database import db


def export_all() -> list[str]:
    written = []
    for v in db.POWERBI_VIEWS:
        path = config.POWERBI_DIR / f"{v}.csv"
        db.read_sql(f"SELECT * FROM {v}").to_csv(path, index=False)
        written.append(str(path))
    return written
