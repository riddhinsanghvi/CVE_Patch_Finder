"""StepSecurity and Sysdig blog feeds.

The feeds carry little detail (Sysdig descriptions are empty), so the article
page is fetched too. Only pages on the feed's own host are ever requested.
"""
import re
import xml.etree.ElementTree as ET
from datetime import timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlparse

from ..http import FetchError, request

FEEDS = {
    "stepsecurity": "https://www.stepsecurity.io/blog/rss.xml",
    "sysdig": "https://www.sysdig.com/blog/rss.xml",
}


class Post:
    def __init__(self, source, title, url, published, text, fetched):
        self.source, self.title, self.url = source, title, url
        self.published, self.text, self.fetched = published, text, fetched


class BlogFeed:
    def __init__(self, name, url=None, fetch=request):
        self.name, self.url, self.fetch = name, url or FEEDS[name], fetch

    def poll(self, since, until):
        raw = self.fetch(self.url)
        if b"<!DOCTYPE" in raw[:2000] or b"<!ENTITY" in raw:
            raise FetchError("feed contains a DTD, refused")
        try:
            items = ET.fromstring(raw).findall("./channel/item")
        except ET.ParseError as exc:
            raise FetchError(f"{self.name} feed is not valid XML") from exc
        if not items:
            raise FetchError(f"{self.name} feed has no items, its format may have changed")
        posts, oldest = [], None
        for item in items:
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            when = _date(item.findtext("pubDate"))
            if when:
                oldest = min(oldest or when, when)
            if when and when.date() < since.date():
                continue                   # an unreadable date is kept, not dropped
            text = page_text((item.findtext("description") or "").encode())
            same_host = (urlparse(link).scheme, urlparse(link).netloc) == ("https", urlparse(self.url).netloc)
            fetched = False
            if same_host:
                try:
                    text += "\n" + page_text(self.fetch(link))
                    fetched = True
                except FetchError:
                    pass                   # recorded on the post, sent to review later
            posts.append(Post(self.name, title, link, when.isoformat() if when else "", text, fetched))
        # If even the oldest entry is newer than our checkpoint, posts may have scrolled off.
        self.gap = bool(oldest and oldest.date() > since.date())
        return posts


def _date(value):
    try:
        d = parsedate_to_datetime(value)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


class _Text(HTMLParser):
    SKIP = {"script", "style", "nav", "footer", "header", "noscript", "svg"}

    def __init__(self):
        super().__init__()
        self.depth, self.out = 0, []

    def handle_starttag(self, tag, attrs):
        self.depth += tag in self.SKIP

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.depth:
            self.depth -= 1

    def handle_data(self, data):
        if not self.depth:
            self.out.append(data)


def page_text(raw):
    parser = _Text()
    parser.feed(raw.decode("utf-8", "replace"))
    return re.sub(r"\s+", " ", " ".join(parser.out)).strip()
