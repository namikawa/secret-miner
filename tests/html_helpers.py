"""HTML の構造と、タグを除いてエスケープを戻したテキストの検査。"""

from html.parser import HTMLParser


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements = []
        self.text = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))
        if tag == "style":
            self.hidden += 1
        if tag in {"section", "p", "tr", "li", "h1", "h2", "h3", "div"}:
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag == "style":
            self.hidden -= 1
        if tag in {"td", "th", "dt"}:
            self.text.append(" ")
        if tag in {"section", "p", "tr", "li", "h1", "h2", "h3", "div"}:
            self.text.append("\n")

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def html_text(html):
    parser = ReportParser()
    parser.feed(html)
    return "".join(parser.text)
