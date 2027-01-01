#!/usr/bin/env python3
"""Drafts threat hunts from a threat report, for a person to judge.

  draft_hunts.py start <name> <https address or file> --bundle DIR --database NAME [--sensors FILE]
  draft_hunts.py pick <name> --draft 1,3 [--by-eye 4] --scope "servers, 30 days"
  draft_hunts.py draft <name>

The results are in ./draft-hunts/<name>.
"""
import sys

# An older Python can parse this file, and no other here.
if sys.version_info < (3, 11):
    sys.exit("draft_hunts.py needs Python 3.11 or newer, and this is %d.%d" % sys.version_info[:2])

import commands  # noqa: E402

if __name__ == "__main__":
    commands.main(__doc__)
