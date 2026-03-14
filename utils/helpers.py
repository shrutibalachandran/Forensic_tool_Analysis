import logging
import re
import struct
from typing import Optional

logger = logging.getLogger(__name__)

class ByteUtils:
    """
    Forensic utility class for handling binary data, including
    decompression wrappers and hex parsing.
    """

    @staticmethod
    def extract_strings(data: bytes, min_length: int = 4) -> list[str]:
        """
        Forensic equivalent of the 'strings' command. Extract printable ASCII.
        """
        strings = []
        pattern = re.compile(rb'[\x20-\x7E]{' + str(min_length).encode() + rb',}')
        for match in pattern.finditer(data):
            try:
                strings.append(match.group().decode('utf-8'))
            except UnicodeDecodeError:
                continue
        return strings

    @staticmethod
    def decompress_snappy(data: bytes) -> Optional[bytes]:
        """
        LevelDB frequently compresses value blocks using Google's Snappy algorithm.
        In Python, this often requires the python-snappy library. We will provide 
        a stub here that logs an error if the library is not installed, but attempts 
        decompression if it is.
        """
        try:
            import snappy
            return snappy.uncompress(data)
        except ImportError:
            logger.warning("python-snappy library not installed. Cannot decompress Snappy blocks.")
            return None
        except Exception as e:
            logger.debug(f"Failed to decompress block as Snappy: {e}")
            return None
