"""Add install metadata only to the HTTPS distribution. The portable file stays self-contained."""
from pathlib import Path
import shutil

WEB = Path('web')
SITE = Path('_site')
head = '''<link rel="manifest" href="./manifest.webmanifest">
  <link rel="apple-touch-icon" href="./icon-192.png">
  <link rel="alternate" type="application/rss+xml" title="ZeroWatch" href="./rss.xml">'''


def stage():
    for name in ('manifest.webmanifest','sw.js','icon-192.png','icon-512.png'):
        shutil.copyfile(WEB/name,SITE/name)
    html = Path('ZeroWatch.html').read_text(encoding='utf-8')
    (SITE/'index.html').write_text(html.replace('<!--PWA-->',head),encoding='utf-8')


if __name__ == '__main__':
    stage()
