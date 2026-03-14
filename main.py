import logging
import sys
import os

# Configure global logging for forensic traceability
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [%(levelname)s] - %(name)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("forensic_pipeline.log", mode='w')
    ]
)
logger = logging.getLogger("ForensicPipeline")

# Import forensic pipeline modules
# We wrap these in a try-except block to provide clear errors if a module is missing
try:
    from application_detection import ApplicationDetector
    from path_loader import PathLoader
    from directory_scanner import DirectoryScanner
    from leveldb_parser import LevelDBParser
    from cache_parser import CacheParser
    from json_carver import JSONCarver
    from artifact_merger import ArtifactMerger
    from conversation_reconstructor import ConversationReconstructor
    from report_generator import ReportGenerator
except ImportError as e:
    logger.error(f"Failed to import a critical pipeline module: {e}")
    sys.exit(1)


def main():
    """
    Main orchestration function for the LLM Digital Forensics Tool pipeline.
    Connects all 8 core modules in sequence to extract, process, and report artifacts.
    """
    print("=" * 60)
    print(" " * 10 + "LLM Digital Forensics Tool Pipeline")
    print("=" * 60)
    logger.info("Initializing forensic extraction pipeline...")

    try:
        # Step 1: Detect installed LLM applications
        print("\n[Step 1/8] Detecting installed LLM applications...")
        logger.info("Step 1: Application Detection initialized.")
        detected_apps = ApplicationDetector.detect()
        
        if not detected_apps:
            print("[-] No supported LLM applications detected. Exiting.")
            logger.warning("Pipeline terminated: No applications found.")
            return

        # Step 2: Load artifact storage paths
        print("\n[Step 2/8] Loading artifact storage directories...")
        logger.info("Step 2: Path Loading initialized.")
        app_paths = PathLoader.load_paths(detected_apps)

        if not app_paths:
            print("[-] No recoverable paths resolved. Exiting.")
            logger.warning("Pipeline terminated: No paths loaded.")
            return

        # Connect the remaining modules using the populated app_paths
        for app_name, paths in app_paths.items():
            print(f"\n" + "-" * 40)
            print(f"[*] Processing Application: {app_name}")
            print("-" * 40)
            logger.info(f"Targeting active extraction on {app_name}")

            # ----------------------------------------------------------------------
            # NOTE: The following steps are structured to connect the remaining
            # modules. Once the downstream modules are fully implemented, uncomment
            # and integrate their method calls below.
            # ----------------------------------------------------------------------

            # Step 3: Scan directories for artifact files
            print("[Step 3/8] Scanning directories for target forensic files...")
            logger.info(f"Scanning IndexedDB: {paths.get('indexeddb')}")
            logger.info(f"Scanning Cache: {paths.get('cache')}")
            files_manifest = DirectoryScanner.scan(paths)
            print(f"    -> Found {len(files_manifest['leveldb_files'])} LevelDB files")
            print(f"    -> Found {len(files_manifest['cache_files'])} Cache files")

            # Step 4: Parse LevelDB artifacts
            print("[Step 4/8] Extracting from binary LevelDB architecture...")
            leveldb_artifacts = LevelDBParser.parse(files_manifest.get('leveldb_files', []))

            # Step 5: Parse Cache artifacts
            print("[Step 5/8] Decoding HTTP responses and Cache block structures...")
            cache_artifacts = CacheParser.parse(files_manifest.get('cache_files', []))

            # Step 5.5: Validate and Carve strict JSON
            print("[*] Forensically carving strict JSON from raw extractions...")
            leveldb_artifacts = JSONCarver.carve_and_parse(leveldb_artifacts)
            cache_artifacts = JSONCarver.carve_and_parse(cache_artifacts)

            # Step 6: Merge recovered artifacts
            print("[Step 6/8] Merging and deduplicating fragmented artifacts...")
            merged_artifacts = ArtifactMerger.merge(leveldb_artifacts, cache_artifacts)

            # Step 7: Reconstruct conversations
            print("[Step 7/8] Semantically reconstructing multi-turn conversations...")
            conversations = ConversationReconstructor.reconstruct(merged_artifacts)

            # Step 8: Generate forensic reports
            print("[Step 8/8] Generating final forensic intelligence reports...")
            ReportGenerator.generate_reports(app_name, conversations)

            print(f"[+] Successfully completed forensic processing for {app_name}.")
            logger.info(f"Extraction pipeline completed successfully for {app_name}.")

    except PermissionError as pe:
        logger.error(f"Permission denied during pipeline execution. Run as Administrator if needed. Error: {pe}")
        print(f"\n[!] PERMISSION ERROR: {pe}")
    except Exception as e:
        logger.critical(f"A critical error occurred causing pipeline failure: {e}", exc_info=True)
        print(f"\n[!] CRITICAL FAILURE: An unexpected exception occurred. Check forensic_pipeline.log for details.")
    finally:
        print("\n" + "=" * 60)
        print(" " * 10 + "Forensic Pipeline Execution Complete")
        print("=" * 60)
        logger.info("Forensic pipeline shutdown.")

if __name__ == "__main__":
    main()
