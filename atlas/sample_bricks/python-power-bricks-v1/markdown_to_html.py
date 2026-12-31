"""Convert simple Markdown (headings, bold, lists) to HTML. Stdlib only, no network, no deleting files."""
import sys, os
WRAP_DOCUMENT = False  # Wrap in html/body tags

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re, html

def inline(s):
    s=html.escape(s)
    s=re.sub(r"\*\*(.+?)\*\*",r"<strong>\1</strong>",s)
    s=re.sub(r"\*(.+?)\*",r"<em>\1</em>",s)
    return s
def main():
    out=[]; in_list=False
    for line in read_input().splitlines():
        if line.startswith("- "):
            if not in_list: out.append("<ul>"); in_list=True
            out.append(f"<li>{inline(line[2:])}</li>"); continue
        if in_list: out.append("</ul>"); in_list=False
        m=re.match(r"(#{1,6}) (.+)",line)
        if m: out.append(f"<h{len(m.group(1))}>{inline(m.group(2))}</h{len(m.group(1))}>")
        elif line.strip(): out.append(f"<p>{inline(line)}</p>")
    if in_list: out.append("</ul>")
    body="\n".join(out)
    print(f"<html><body>\n{body}\n</body></html>" if WRAP_DOCUMENT else body)

if __name__ == "__main__":
    main()
