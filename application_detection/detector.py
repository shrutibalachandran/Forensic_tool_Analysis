import os
import logging
from typing import Dict

# Configure logger for this module for forensic traceability
logger = logging.getLogger(__name__)

class ApplicationDetector:
    """
    Detects installed LLM desktop applications on a Windows system.
    Relevant for digital forensic investigations to locate artifact sources.
    """

    # Dictionary containing the supported applications and their default Windows paths
    # os.path.expandvars is used to resolve environment variables like %LOCALAPPDATA%
    SUPPORTED_APPS = {
        "ChatGPT": os.path.expandvars(r"%LOCALAPPDATA%\Packages\OpenAI.ChatGPTDesktop"),
        "Claude": os.path.expandvars(r"%APPDATA%\Claude")
    }

    @staticmethod
    def detect() -> Dict[str, str]:
        """
        Scans expected installation directories for supported LLM applications.

        Returns:
            Dict[str, str]: A dictionary mapping the detected application name 
                            to its absolute base path.
        """
        detected_apps = {}
        logger.info("Starting detection of LLM desktop applications...")

        for app_name, app_path in ApplicationDetector.SUPPORTED_APPS.items():
            try:
                # Forensic check: Verify if the directory exists and is accessible
                if os.path.exists(app_path) and os.path.isdir(app_path):
                    logger.info(f"[{app_name}] Detected installation at: {app_path}")
                    detected_apps[app_name] = app_path
                else:
                    logger.debug(f"[{app_name}] Not found at expected path: {app_path}")
                    
            except PermissionError as e:
                # Handle cases where the forensic tool lacks permissions to read the directory
                logger.error(f"Permission denied while accessing path for {app_name}: {app_path} - {e}")
            except Exception as e:
                # Catch-all for any unexpected OS errors during the check
                logger.exception(f"Unexpected error during detection for {app_name}: {e}")

        logger.info(f"Application detection complete. Found {len(detected_apps)} application(s).")
        return detected_apps

if __name__ == "__main__":
    # Simple standalone test execution with basic logging setup
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    detected = ApplicationDetector.detect()
    for name, path in detected.items():
        print(f"Found {name}: {path}")
