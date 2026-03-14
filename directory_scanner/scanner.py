import os
import logging
import re
from typing import Dict, List, TypedDict

logger = logging.getLogger(__name__)

class FilesManifest(TypedDict):
    """Manifest of discovered forensic target files."""
    leveldb_files: List[str]
    cache_files: List[str]

class DirectoryScanner:
    """
    Scans specified directories to locate and catalog forensic target files.
    Specifically targets LevelDB (.ldb, .log) and Chromium Cache 
    (data_*, f_*, index) structures.
    """

    # Regex patterns for files of forensic interest
    # LevelDB typically uses .ldb (LevelDB data) and .log (Write-Ahead Logs)
    LEVELDB_PATTERN = re.compile(r'^.*\.(ldb|log)$', re.IGNORECASE)
    
    # Chromium Cache uses 'index', 'data_0', 'data_1', etc., and 'f_xxxxxx'
    CACHE_PATTERN = re.compile(r'^(index|data_\d+|f_[a-fA-F0-9]+)$', re.IGNORECASE)

    @staticmethod
    def scan(app_paths: Dict[str, str]) -> FilesManifest:
        """
        Recursively traverses the provided IndexedDB and Cache paths to 
        build a manifest of relevant files to parse.

        Args:
            app_paths (Dict[str, str]): Dictionary containing 'indexeddb' 
                                        and 'cache' absolute directory paths.

        Returns:
            FilesManifest: A dictionary mapping 'leveldb_files' and 'cache_files'
                           to lists of absolute file paths found.
        """
        manifest: FilesManifest = {
            "leveldb_files": [],
            "cache_files": []
        }

        indexeddb_path = app_paths.get("indexeddb")
        cache_path = app_paths.get("cache")

        if indexeddb_path:
            logger.info(f"Initiating scan of IndexedDB directory: {indexeddb_path}")
            manifest["leveldb_files"] = DirectoryScanner._scan_directory(
                indexeddb_path, DirectoryScanner.LEVELDB_PATTERN
            )
            logger.info(f"Discovered {len(manifest['leveldb_files'])} LevelDB files.")

        if cache_path:
            logger.info(f"Initiating scan of Cache directory: {cache_path}")
            manifest["cache_files"] = DirectoryScanner._scan_directory(
                cache_path, DirectoryScanner.CACHE_PATTERN
            )
            logger.info(f"Discovered {len(manifest['cache_files'])} Cache files.")

        return manifest

    @staticmethod
    def _scan_directory(base_path: str, pattern: re.Pattern) -> List[str]:
        """
        Helper method to recursively walk a directory and yield files matching a regex.
        """
        matched_files = []
        
        if not os.path.exists(base_path):
            logger.warning(f"Target directory does not exist or is inaccessible: {base_path}")
            return matched_files

        try:
            for root, _, files in os.walk(base_path):
                for file in files:
                    if pattern.match(file):
                        full_path = os.path.join(root, file)
                        matched_files.append(full_path)
                        # High-verbosity logging for tracing specific forensic evidence files
                        logger.debug(f"Found target file: {full_path}")
        except PermissionError as e:
            logger.error(f"Permission denied while traversing {base_path}: {e}")
        except Exception as e:
            logger.exception(f"Unexpected error while scanning {base_path}: {e}")

        return matched_files

if __name__ == "__main__":
    # Simple standalone test
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    # Example dummy path to test regex matching (creating dummy files)
    import tempfile
    with tempfile.TemporaryDirectory() as temp_dir:
        os.makedirs(os.path.join(temp_dir, "IndexedDB"))
        os.makedirs(os.path.join(temp_dir, "Cache"))
        
        # Create some dummy files
        open(os.path.join(temp_dir, "IndexedDB", "000005.ldb"), 'w').close()
        open(os.path.join(temp_dir, "IndexedDB", "000008.log"), 'w').close()
        open(os.path.join(temp_dir, "IndexedDB", "CURRENT"), 'w').close() # Should ignore
        
        open(os.path.join(temp_dir, "Cache", "index"), 'w').close()
        open(os.path.join(temp_dir, "Cache", "data_0"), 'w').close()
        open(os.path.join(temp_dir, "Cache", "f_00001a"), 'w').close()
        open(os.path.join(temp_dir, "Cache", "ignored.txt"), 'w').close() # Should ignore
        
        app_paths = {
            "indexeddb": os.path.join(temp_dir, "IndexedDB"),
            "cache": os.path.join(temp_dir, "Cache")
        }
        
        manifest = DirectoryScanner.scan(app_paths)
        print("LevelDB Files:", [os.path.basename(f) for f in manifest["leveldb_files"]])
        print("Cache Files:", [os.path.basename(f) for f in manifest["cache_files"]])
