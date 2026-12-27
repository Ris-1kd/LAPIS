"""Safe static-analysis driver for CVE-2025-55156.

The PoC models the vulnerable pyload link-info update path without opening a
database. Static taint tools should follow the URL value into the SQL query
constructed in FileDatabase.update_link_info.
"""

from pyload.core.database.file_database import FileDatabaseMethods


def cve_2025_55156_source():
    return "https://example.invalid/'); DROP TABLE links; --"


def cve_2025_55156_driver(db: FileDatabaseMethods = None):
    url = cve_2025_55156_source()
    data = [("name", 1, 2, url)]; db = db or _new_probe_db()
    return db.update_link_info(data)


def _new_probe_db():
    """Supply a recording cursor so the configured SQL sink can be probed safely."""
    from pyload.core.utils.struct.style import style

    class RecordingCursor:
        def executemany(self, query, rows):
            self.last_query = query

        def execute(self, query):
            self.last_query = query

        def __iter__(self):
            return iter(())

    class ProbeDB(FileDatabaseMethods):
        def __init__(self):
            self.c = RecordingCursor()

        def queue(self, function, *args):
            return function(self, *args)

    db = ProbeDB()
    style.set_db(db)
    return db
