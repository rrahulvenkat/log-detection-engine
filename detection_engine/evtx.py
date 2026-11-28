"""Windows .evtx files -> the one-event-per-line XML that windows.py reads.

    python -m detection_engine.evtx Security.evtx > security.xml
    log-detection-engine Security.evtx            (the command line converts .evtx itself)

A saved event log (.evtx) is a binary format. `wevtutil qe ... /f:xml` on
Windows turns it into XML, but on Linux or macOS, or for files someone
sent you, you need a parser: this uses python-evtx (Apache-2.0), an
OPTIONAL dependency so the rest of the engine stays dependency-free:

    pip install "log-detection-engine[evtx]"

python-evtx writes each event as XML spread over several lines, and its
times as "2019-03-19 23:35:07.524200+00:00". This module turns each event
into ONE line in the same shape wevtutil writes:
  * layout newlines between tags are dropped, but newlines INSIDE a value
    (a PowerShell script, a multi-line command) are kept, written as &#10;
    so the event still fits on one line
  * SystemTime becomes ISO 8601 UTC with a "Z", like wevtutil's
  * an event that isn't well-formed XML is skipped and counted, not fatal:
    one damaged record shouldn't hide the rest of the file
"""

import argparse
import sys
import xml.etree.ElementTree as ET
from datetime import timezone

from .parsers import parse_iso_time

EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
ET.register_namespace("", EVENT_NS)          # write <Event xmlns="..."> rather than <ns0:Event>


class MissingDependency(RuntimeError):
    pass


def records(path):
    """Yield each record's XML from an .evtx file, as python-evtx writes it."""
    try:
        import Evtx.Evtx as evtx
    except ImportError:
        raise MissingDependency("reading .evtx needs python-evtx: "
                                'pip install "log-detection-engine[evtx]"') from None
    # python-evtx reads the file through a memory map, so each record has
    # to be rendered while the file is still open.
    with evtx.Evtx(str(path)) as log:
        for record in log.records():
            yield record.xml()


def one_line(xml):
    """One event's XML (any layout) -> a single line. Raises ValueError if it isn't XML."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as err:
        raise ValueError(f"not well-formed XML: {err}") from None
    for element in root.iter():
        if element.tail is not None and not element.tail.strip():
            element.tail = None                       # layout between tags
        if len(element) and element.text is not None and not element.text.strip():
            element.text = None                       # layout before the first child
    created = root.find(f"{{{EVENT_NS}}}System/{{{EVENT_NS}}}TimeCreated")
    if created is not None and created.get("SystemTime"):
        when = parse_iso_time(created.get("SystemTime"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)  # .evtx times are UTC
        created.set("SystemTime", when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"))
    # Any newline left is inside a value; &#10; keeps it without breaking the line.
    return ET.tostring(root, encoding="unicode").replace("\r", "&#13;").replace("\n", "&#10;")


class Converter:
    """Converts records and remembers how many it had to skip."""

    def __init__(self):
        self.converted = 0
        self.skipped = 0
        self.errors = []

    def lines(self, xml_records):
        for number, xml in enumerate(xml_records, start=1):
            try:
                line = one_line(xml)
            except ValueError as err:
                self.skipped += 1
                if len(self.errors) < 5:
                    self.errors.append(f"record {number}: {err}")
                continue
            self.converted += 1
            yield line


def evtx_lines(path, converter=None):
    """All events in an .evtx file, as one-line XML."""
    return list((converter or Converter()).lines(records(path)))


def main(argv=None, out=sys.stdout):
    p = argparse.ArgumentParser(prog="python -m detection_engine.evtx",
                                description="Convert a Windows .evtx file to one-event-per-line XML.")
    p.add_argument("evtx", help="the .evtx file")
    args = p.parse_args(argv)
    converter = Converter()
    try:
        for line in converter.lines(records(args.evtx)):
            print(line, file=out)
    except (MissingDependency, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    print(f"{converter.converted} events converted, {converter.skipped} skipped", file=sys.stderr)
    for err in converter.errors:
        print(f"  {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
