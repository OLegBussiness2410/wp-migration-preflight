"""Generate an entirely fictional example in a new directory."""
import argparse
import gzip
from pathlib import Path
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
args = parser.parse_args()
root = args.directory
root.mkdir(parents=True, exist_ok=False)
uploads = root / "uploads" / "2026" / "12"
uploads.mkdir(parents=True)
(uploads / "sample.txt").write_bytes(b"Synthetic media for migration testing.\n")
(root / "export.xml").write_text('''<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:wp="http://wordpress.org/export/1.2/" xmlns:content="http://purl.org/rss/1.0/modules/content/">
 <channel>
  <title>Fictional example website</title>
  <wp:wxr_version>1.2</wp:wxr_version>
  <wp:base_site_url>https://example.test</wp:base_site_url>
  <item><wp:post_id>1</wp:post_id><wp:post_type>post</wp:post_type><wp:post_parent>0</wp:post_parent>
   <content:encoded><![CDATA[<a href="/wp-content/uploads/2026/12/sample.txt">Demo</a>]]></content:encoded>
  </item>
  <item><wp:post_id>2</wp:post_id><wp:post_type>attachment</wp:post_type><wp:post_parent>1</wp:post_parent>
   <wp:postmeta><wp:meta_key>_wp_attached_file</wp:meta_key><wp:meta_value>2026/12/sample.txt</wp:meta_value></wp:postmeta>
  </item>
 </channel>
</rss>
''', encoding="utf-8")
with zipfile.ZipFile(root / "uploads.zip", "w", compression=zipfile.ZIP_DEFLATED) as z:
    z.write(uploads / "sample.txt", "uploads/2026/12/sample.txt")
with gzip.open(root / "database.sql.gz", "wb") as file:
    file.write(b"-- Fictional fixture, not a restorable WordPress database\n")
print(root)
