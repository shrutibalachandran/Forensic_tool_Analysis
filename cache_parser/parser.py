import os
import logging
import re
import gzip
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class CacheParser:
    """
    Parses Chromium disk cache files (data_*, f_*) for forensic artifacts.
    Chromium cache files often store raw HTTP payloads, which may contain 
    compressed (gzip) JSON responses containing chat histories.
    """

    # Matches HTTP header patterns that indicate a JSON payload follows
    HTTP_JSON_HEADER_PATTERN = re.compile(rb'HTTP/1\.[01] 200 OK.*?Content-Type: application/json', re.IGNORECASE | re.DOTALL)
    
    # Matches heuristic JSON-like structures similar to the LevelDB parser
    # Looking for a message UUID
    JSON_HEURISTIC_PATTERN = re.compile(rb'\{[^{}]*?"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"[^{}]*?\}', re.IGNORECASE)

    @staticmethod
    def parse(cache_files: List[str]) -> List[Dict[str, Any]]:
        """
        Iterates through cache files, reads binary content, and extracts 
        potential raw JSON artifacts, accounting for common web encodings.

        Args:
            cache_files (List[str]): Absolute paths to cache files.

        Returns:
            List[Dict]: A list of raw extracted artifacts.
        """
        raw_artifacts = []
        logger.info(f"Initiating binary parsing of {len(cache_files)} Cache file(s)...")

        for file_path in cache_files:
            if not os.path.exists(file_path):
                continue
                
            try:
                # Read file as binary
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

                # 1. Look for uncompressed JSON blocks via heuristic carving
                extracted = CacheParser._carve_json_blocks(binary_data, file_path)
                raw_artifacts.extend(extracted)
                
                # 2. Look for gzip compressed data blocks often found in HTTP cache
                # The gzip magic numbers are \x1f\x8b
                if b'\x1f\x8b' in binary_data:
                    decompressed_artifacts = CacheParser._extract_gzip_blocks(binary_data, file_path)
                    raw_artifacts.extend(decompressed_artifacts)

            except PermissionError:
                logger.error(f"Permission denied reading Cache file, bypass failed: {file_path}")
            except Exception as e:
                logger.debug(f"Error parsing cache file {file_path}: {e}")

        logger.info(f"Cache parsing complete. Extracted {len(raw_artifacts)} potential raw artifacts.")
        return raw_artifacts

    @staticmethod
    def _carve_json_blocks(data: bytes, source_path: str) -> List[Dict[str, Any]]:
        found_blocks = []
        for match in CacheParser.JSON_HEURISTIC_PATTERN.finditer(data):
            try:
                raw_string = match.group().decode('utf-8', errors='ignore')
                found_blocks.append({
                    "source": source_path,
                    "offset": match.start(),
                    "raw_data": raw_string,
                    "extraction_method": "raw_heuristic"
                })
            except Exception:
                pass
        return found_blocks

    @staticmethod
    def _extract_gzip_blocks(data: bytes, source_path: str) -> List[Dict[str, Any]]:
        """
        Hunts for the gzip magic signature, attempts decompression, and carves 
        JSON from the resulting plaintext.
        """
        found_blocks = []
        gzip_magic = b'\x1f\x8b\x08'
        
        # Find all occurrences of the gzip magic header
        offset = 0
        while True:
            offset = data.find(gzip_magic, offset)
            if offset == -1:
                break
                
            # Attempt to decompress from this offset to the end
            # This is a brute-force forensic method because cache files append blocks
            try:
                # We feed a slice of data to gzip. It will stop at the end of the first valid gz member
                decompressed = gzip.decompress(data[offset:])
                
                # If decompression succeeds, run our heuristic carver on the plaintext!
                carved = CacheParser._carve_json_blocks(decompressed, f"{source_path} (gzip_offset_{offset})")
                for c in carved:
                    c["extraction_method"] = "gzip_decompressed"
                found_blocks.extend(carved)
                
            except Exception:
                # Expected to fail frequently on false positive magic numbers or truncated streams
                pass
                
            offset += 3 # Move past this magic number

        return found_blocks
