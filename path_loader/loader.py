import os
import logging
from typing import Dict, TypedDict

logger = logging.getLogger(__name__)

class ArtifactPaths(TypedDict):
    """Type definition for the artifact paths of a single application."""
    indexeddb: str
    cache: str

class PathLoader:
    """
    Loads and resolves artifact storage directories (IndexedDB and Cache) 
    for installed LLM desktop applications.
    """

    # Relative paths from the base application installation directory
    # used to locate the specific forensic artifacts requested
    RELATIVE_PATHS = {
        "ChatGPT": {
            "indexeddb": os.path.join("LocalCache", "Roaming", "ChatGPT", "IndexedDB"),
            "cache": os.path.join("LocalCache", "Roaming", "ChatGPT", "Cache", "Cache_Data")
        },
        "Claude": {
            "indexeddb": "IndexedDB",
            "cache": os.path.join("Cache", "Cache_Data")
        }
    }

    @staticmethod
    def load_paths(detected_apps: Dict[str, str]) -> Dict[str, ArtifactPaths]:
        """
        Given a dictionary of detected applications and their base paths,
        resolves the absolute paths to their IndexedDB and Cache directories.

        Args:
            detected_apps (Dict[str, str]): Dictionary of app names to base paths.
                                            (e.g., from ApplicationDetector)

        Returns:
            Dict[str, ArtifactPaths]: A dictionary mapping the app name to its 
                                      resolved storage directory paths.
        """
        loaded_paths = {}
        logger.info(f"Loading artifact storage paths for {len(detected_apps)} detected application(s)...")

        for app_name, base_path in detected_apps.items():
            if app_name not in PathLoader.RELATIVE_PATHS:
                logger.warning(f"[{app_name}] No relative path definitions found for this application.")
                continue

            # Resolve absolute paths based on the application's base directory
            indexeddb_path = os.path.join(base_path, PathLoader.RELATIVE_PATHS[app_name]["indexeddb"])
            cache_path = os.path.join(base_path, PathLoader.RELATIVE_PATHS[app_name]["cache"])

            loaded_paths[app_name] = {
                "indexeddb": indexeddb_path,
                "cache": cache_path
            }

            # Forensic logging: Record the resolved target paths
            logger.info(f"[{app_name}] Resolved IndexedDB path: {indexeddb_path}")
            logger.info(f"[{app_name}] Resolved Cache path: {cache_path}")

            # Note: We do not strictly enforce os.path.exists() here because in some scenarios
            # (e.g., analyzing an offline disk image), the base path might exist but specific
            # subdirectories might have been deleted or not yet created by the app.
            # The directory_scanner will handle missing directories gracefully.

        logger.info("Path loading complete.")
        return loaded_paths

if __name__ == "__main__":
    # Simple standalone test execution
    import sys
    import os
    
    # Adding parent directory to path to allow importing application_detection
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    
    try:
        from application_detection import ApplicationDetector
        
        logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        
        # 1. Detect applications
        detected = ApplicationDetector.detect()
        
        # 2. Load artifact paths
        paths = PathLoader.load_paths(detected)
        
        for app, app_paths in paths.items():
            print(f"\n{app} Artifact Paths:")
            print(f"  IndexedDB: {app_paths['indexeddb']}")
            print(f"  Cache:     {app_paths['cache']}")
            
    except ImportError:
        print("Could not import ApplicationDetector for testing.")
