import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

class Markup(HTMLParser):
    def __init__(self, filename):
        super().__init__()
        self.tags = []
        self.feed((ROOT / filename).read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

class AcademyPathways(unittest.TestCase):
    def test_public_entry_links_to_workbook(self):
        self.assertIn("academy-pathways.html", [a.get("href") for t, a in Markup("index.html").tags if t == "a"])

    def test_independent_and_navigable(self):
        tags = Markup("academy-pathways.html").tags
        ids = [a["id"] for _, a in tags if "id" in a]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertNotIn("script", [t for t, _ in tags])
        self.assertNotIn("iframe", [t for t, _ in tags])
        for tag, a in tags:
            if tag not in {"a", "link"}:
                continue
            href = a["href"]
            if href.startswith("#"):
                self.assertIn(href[1:], ids)
            elif urlsplit(href).netloc:
                self.assertEqual(urlsplit(href).scheme, "https")
            else:
                self.assertTrue((ROOT / urlsplit(href).path).is_file())

    def test_rubric_for_each_case(self):
        tags = Markup("academy-pathways.html").tags
        lessons = [a["id"] for t, a in tags if t == "section" and a.get("class") == "lesson"]
        self.assertEqual(set(lessons) - {"worksheet"}, {"students", "soc", "engineers", "architects", "researchers", "xiot", "ai", "capstone"})
        self.assertEqual(len([1 for t, _ in tags if t == "summary"]), 8)

class AcademyCredentials(unittest.TestCase):
    def test_all_tracks_link_to_role_based_credentials(self):
        page = Markup("academy-credentials.html")
        ids = {a.get("id") for _, a in page.tags}
        dashboard_links = {a.get("href") for tag, a in Markup("index.html").tags if tag == "a"}
        for track in ("it", "ot", "xiot", "ai"):
            self.assertIn(track, ids)
            self.assertIn("academy-credentials.html#" + track, dashboard_links)
        for tag, attr in page.tags:
            if tag != "a":
                continue
            url = urlsplit(attr["href"])
            if url.netloc:
                self.assertEqual(url.scheme, "https")
            elif url.path:
                self.assertTrue((ROOT / url.path).is_file())
            else:
                self.assertIn(url.fragment, ids)
