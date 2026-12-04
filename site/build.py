"""Builds site/index.html (the rot8.ini8labs.tech home page, served by `rot8 serve`) from site/home.html.

    python3 -I site/build.py

Placeholders in home.html:
  {{icon:NAME}}           a Lucide icon from assets/icons, inline, stroked in currentColor
  {{svg:PATH:PREFIX}}     an SVG file (path from the repo root), ids prefixed so several can share a page
  {{inner:PATH:PREFIX}}   the same, without the outer <svg> tag (to place inside another SVG)
  {{arc}}                 the path data of the arrow ring in the Rot8 mark
  {{ticks}}               the dial's tick marks
"""
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(path):
    with open(os.path.join(ROOT, path), encoding='utf-8') as f:
        s = f.read()
    return s[s.find('<svg'):]


def icon(name):
    s = read(f'assets/icons/{name}.svg')
    inner = s.split('>', 1)[1].rsplit('</svg>', 1)[0]
    inner = ''.join(line.strip() for line in inner.splitlines())
    return ('<svg class="i" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round">{inner}</svg>')


def svg(path, prefix):
    s = read(path)
    s = re.sub(r'id="([^"]+)"', lambda m: f'id="{prefix}{m.group(1)}"', s)
    return re.sub(r'url\(#([^)]+)\)', lambda m: f'url(#{prefix}{m.group(1)})', s)


def inner(path, prefix):
    return svg(path, prefix).split('>', 1)[1].rsplit('</svg>', 1)[0]


def arc():
    return re.search(r'<path d="(M[^"]+)" fill="none"', read('assets/logo/rot8-mark-plain.svg')).group(1)


def ticks(cx=320, cy=280, r=252):
    out = []
    for i in range(120):
        a = math.radians(i * 3)
        long = i % 10 == 0
        r0 = r - (9 if long else 4)
        x0, y0 = cx + r0 * math.cos(a), cy + r0 * math.sin(a)
        x1, y1 = cx + r * math.cos(a), cy + r * math.sin(a)
        cls = ' class="lt"' if long else ''
        out.append(f'<line x1="{x0:.1f}" y1="{y0:.1f}" x2="{x1:.1f}" y2="{y1:.1f}"{cls}/>')
    return ''.join(out)


def build():
    with open(os.path.join(HERE, 'home.html'), encoding='utf-8') as f:
        s = f.read()
    s = re.sub(r'\{\{icon:([a-z0-9-]+)\}\}', lambda m: icon(m.group(1)), s)
    s = re.sub(r'\{\{svg:([^:}]+):([a-z0-9]+)\}\}', lambda m: svg(m.group(1), m.group(2)), s)
    s = re.sub(r'\{\{inner:([^:}]+):([a-z0-9]+)\}\}', lambda m: inner(m.group(1), m.group(2)), s)
    s = s.replace('{{arc}}', arc()).replace('{{ticks}}', ticks())
    left = re.findall(r'\{\{[^}]*\}\}', s)
    assert not left, f'unfilled placeholders: {left}'
    for need in ('action="/check"', 'name="domain"', 'type="submit"'):
        assert need in s, f'the domain form must keep {need}'
    with open(os.path.join(HERE, 'index.html'), 'w', encoding='utf-8') as f:
        f.write(s)
    print(f'site/index.html {len(s):,} bytes')


if __name__ == '__main__':
    build()
