import os
import logging
import re
from typing import List, Dict, Any
from utils import ByteUtils

logger = logging.getLogger(__name__)

class LevelDBParser:
    """
    Parses Chromium LevelDB files (.ldb and .log) for forensic artifacts.
    As these are binary proprietary storage files, it utilizes regex pattern 
    scanning across the raw hex/binary to identify JSON structures, 
    accounting for potential Snappy compression.
    """

    # Matches the start of what looks like a JSON object containing UUIDs
    # common in LLM chat histories
    JSON_HEURISTIC_PATTERN = re.compile(rb'\{[^{}]*?"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"[^{}]*?\}', re.IGNORECASE)

    @staticmethod
    def parse(leveldb_files: List[str]) -> List[Dict[str, Any]]:
        """
        Iterates through the manifest of LevelDB files, reads their binary 
        content, and extracts potential raw JSON artifact blocks.

        Args:
            leveldb_files (List[str]): Absolute paths to .ldb or .log files.

        Returns:
            List[Dict]: A list of raw extracted artifacts alongside their forensic 
                        source origin (file path and rough byte offset).
        """
        raw_artifacts = []
        logger.info(f"Initiating binary parsing of {len(leveldb_files)} LevelDB file(s)...")

        for file_path in leveldb_files:
            if not os.path.exists(file_path):
                logger.warning(f"File missing during parse phase: {file_path}")
                continue

            try:
                # Read the entire file in binary mode for forensic carving
                # If the file is locked by the active application, read it via a temp copy
                try:
                    with open(file_path, 'rb') as f:
                        binary_data = f.read()
                except PermissionError:
                    import tempfile
                    import subprocess
                    with tempfile.NamedTemporaryFile(delete=False) as tmp:
                        tmp_name = tmp.name
                    # Use windows cmd copy which can sometimes bypass standard python open locks
                    subprocess.run(['cmd', '/c', 'copy', '/y', file_path, tmp_name], 
                                   capture_output=True, text=True)
                    try:
                        with open(tmp_name, 'rb') as f:
                            binary_data = f.read()
                    finally:
                        try:
                            os.remove(tmp_name)
                        except:
                            pass

                logger.debug(f"Loaded {len(binary_data)} bytes from {file_path}")

                # 1. Attempt rapid heuristic regex extraction on raw binary
                # This catches uncompressed JSON shards
                extracted = LevelDBParser._carve_json_blocks(binary_data, file_path)
                raw_artifacts.extend(extracted)

                # Future expansion: Implement block-by-block parsing to decompress
                # Snappy blocks and then run _carve_json_blocks on the plaintext.
                # For this MVP, we perform straight raw carving.

            except PermissionError as pe:
                logger.error(f"Permission denied reading LevelDB file, bypass failed: {file_path} - {pe}")
            except Exception as e:
                logger.exception(f"Unexpected error parsing {file_path}: {e}")

        logger.info(f"LevelDB parsing complete. Extracted {len(raw_artifacts)} potential raw artifacts.")
        return raw_artifacts

    @staticmethod
    def _carve_json_blocks(data: bytes, source_path: str) -> List[Dict[str, Any]]:
        """
        Uses heuristics to find likely JSON objects within a binary stream.
        """
        found_blocks = []
        
        # Searching for patterns that look like UUID-embedded JSON segments
        for match in LevelDBParser.JSON_HEURISTIC_PATTERN.finditer(data):
            try:
                raw_string = match.group().decode('utf-8', errors='ignore')
                found_blocks.append({
                    "source": source_path,
                    "offset": match.start(),
                    "raw_data": raw_string,
                    "extraction_method": "regex_heuristic"
                })
            except Exception as e:
                logger.debug(f"Failed to decode carved block at offset {match.start()}: {e}")

        return found_blocks

if __name__ == "__main__":
    # Standalone execution test
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    # Create dummy file with some fake binary data and a hidden JSON string
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False, suffix=".ldb") as tmp:
        tmp.write(os.urandom(100)) # Random noise
        # A mocked chat history JSON fragment with a UUID
        tmp.write(b'\x00\x01{"id": "123e4567-e89b-12d3-a456-426614174000", "role": "user", "text": "Hello world"}\x00\x00')
        tmp.write(os.urandom(50)) # More noise
        tmp_path = tmp.name

    try:
        results = LevelDBParser.parse([tmp_path])
        print(f"\nExtracted {len(results)} blocks:")
        for r in results:
            print(f"Offset: {r['offset']}, Data: {r['raw_data']}")
    finally:
        os.remove(tmp_path)
