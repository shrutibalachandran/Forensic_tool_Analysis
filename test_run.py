import os
import json
import logging
from directory_scanner import DirectoryScanner
from leveldb_parser import LevelDBParser
from cache_parser import CacheParser
from json_carver import JSONCarver
from artifact_merger import ArtifactMerger
from conversation_reconstructor import ConversationReconstructor
from report_generator import ReportGenerator

logging.basicConfig(level=logging.ERROR) # suppress verbose logs to spotlight the output

mock_dir = r"c:\Users\sreya\OneDrive\Desktop\project5\mock_data"
mock_ldb = os.path.join(mock_dir, "IndexedDB")
mock_cache = os.path.join(mock_dir, "Cache")
os.makedirs(mock_ldb, exist_ok=True)
os.makedirs(mock_cache, exist_ok=True)

with open(os.path.join(mock_ldb, "0001.ldb"), "wb") as f:
    f.write(os.urandom(10))
    j1 = '{"conversation_id": "chat-001", "id": "11112222-3333-4444-5555-666677778888", "role": "user", "content": "What is digital forensics?", "create_time": 1710000000, "title": "Understanding Forensics"}'
    f.write(j1.encode('utf-8'))
    f.write(os.urandom(10))
    j2 = '{"conversation_id": "chat-001", "id": "99998888-7777-6666-5555-444433332222", "role": "assistant", "content": "Digital forensics is the recovery and investigation of material found in digital devices.", "create_time": 1710000020}'
    f.write(j2.encode('utf-8'))

files = DirectoryScanner.scan({"indexeddb": mock_ldb, "cache": mock_cache})
ldb_artifacts = LevelDBParser.parse(files.get("leveldb_files", []))
cache_artifacts = CacheParser.parse(files.get("cache_files", []))

ldb_artifacts = JSONCarver.carve_and_parse(ldb_artifacts)
cache_artifacts = JSONCarver.carve_and_parse(cache_artifacts)

merged = ArtifactMerger.merge(ldb_artifacts, cache_artifacts)
convos = ConversationReconstructor.reconstruct(merged)
ReportGenerator.generate_reports("TestApp", convos, output_dir=mock_dir)

print("\n--- The contents of the generated Markdown file ---")
import glob
md_files = glob.glob(f"{mock_dir}/**/*.md", recursive=True)
for mf in md_files:
    if "TestApp" in mf:
        with open(mf, "r") as f:
            print(f.read())
