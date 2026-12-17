"""
Mageni Antivirus - Détection comportementale des ransomwares.

Surveillance NTFS par USN Change Journal :
- rafales de créations, modifications, suppressions et renommages ;
- détection des extensions de chiffrement connues ;
- détection de commandes visant les sauvegardes Windows ;
- prise en charge des enregistrements USN V2 et V3.

Ce module ne chiffre, ne supprime et ne modifie aucun fichier surveillé.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, List, Optional

import psutil

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ---------------------------------------------------------------------------
# Configuration de détection
# ---------------------------------------------------------------------------

RANSOMWARE_EXTENSIONS = {
    ".locked", ".encrypted", ".crypt", ".ransom", ".enc",
    ".crypto", ".zzz", ".xyz", ".aaa", ".abc",
    ".locky", ".cerber", ".zepto", ".odin", ".thor",
    ".aes", ".blowfish", ".cryptolocker", ".cryptowall",
    ".wcry", ".wncry", ".wannacry", ".petya", ".notpetya",
}

SURVEILLED_EXTENSIONS = {
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
    ".odt", ".ods", ".odp", ".rtf", ".txt",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".raw",
    ".mp4", ".avi", ".mkv", ".mov", ".wmv",
    ".mp3", ".wav", ".flac", ".aac",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".db", ".sqlite", ".mdb", ".accdb",
    ".py", ".js", ".java", ".cpp", ".cs", ".php",
}

SUSPICIOUS_COMMANDS = (
    "vssadmin delete shadows",
    "vssadmin resize shadowstorage",
    "wmic shadowcopy delete",
    "bcdedit /set {default} recoveryenabled no",
    "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
    "wbadmin delete catalog",
    "wbadmin delete systemstatebackup",
)

WEIGHT_RENAME_RANSOMWARE = 10
WEIGHT_RENAME_NORMAL = 5
WEIGHT_DELETE = 5
WEIGHT_MODIFY = 1
WEIGHT_CREATE = 1

SCORE_THRESHOLD_MEDIUM = 30
SCORE_THRESHOLD_HIGH = 50
SCORE_THRESHOLD_CRITICAL = 100

FILES_THRESHOLD = 50
TIME_WINDOW = 30
ALERT_COOLDOWN = 30.0

# Codes Windows
FSCTL_QUERY_USN_JOURNAL = 0x000900F4
FSCTL_READ_USN_JOURNAL = 0x000900BB
FSCTL_CREATE_USN_JOURNAL = 0x000900E7

USN_REASON_DATA_OVERWRITE = 0x00000001
USN_REASON_DATA_EXTEND = 0x00000002
USN_REASON_DATA_TRUNCATION = 0x00000004
USN_REASON_FILE_CREATE = 0x00000100
USN_REASON_FILE_DELETE = 0x00000200
USN_REASON_RENAME_OLD_NAME = 0x00001000
USN_REASON_RENAME_NEW_NAME = 0x00002000
USN_REASON_BASIC_INFO_CHANGE = 0x00008000

ERROR_JOURNAL_NOT_ACTIVE = 1179
ERROR_JOURNAL_ENTRY_DELETED = 1181
USN_BUFFER_SIZE = 1024 * 1024


@dataclass
class RansomwareSignal:
    timestamp: float
    event_type: str
    filepath: str
    extension: str
    weight: int


@dataclass
class USNRecord:
    usn: int
    frn: int
    parent_frn: int
    reason: int
    name: str
    timestamp: int = 0
    major_version: int = 2

    @property
    def is_create(self) -> bool:
        return bool(self.reason & USN_REASON_FILE_CREATE)

    @property
    def is_delete(self) -> bool:
        return bool(self.reason & USN_REASON_FILE_DELETE)

    @property
    def is_rename_old(self) -> bool:
        return bool(self.reason & USN_REASON_RENAME_OLD_NAME)

    @property
    def is_rename_new(self) -> bool:
        return bool(self.reason & USN_REASON_RENAME_NEW_NAME)

    @property
    def is_rename(self) -> bool:
        return self.is_rename_old or self.is_rename_new

    @property
    def is_modify(self) -> bool:
        mask = (
            USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_BASIC_INFO_CHANGE
        )
        return bool(self.reason & mask)


class USNReader:
    """Lit les nouveaux enregistrements du journal USN d'un volume NTFS."""

    def __init__(self, drive_letter: str = "C"):
        self.drive_letter = drive_letter.upper().rstrip(":\\")
        self._handle = None
        self._journal_id = 0
        self._next_usn = 0
        self._lock = threading.Lock()

    @staticmethod
    def _device_io_control(handle, control_code, input_data, output_buffer):
        bytes_returned = wintypes.DWORD(0)
        if input_data is None:
            in_ptr = None
            in_size = 0
        else:
            in_buf = ctypes.create_string_buffer(input_data)
            in_ptr = ctypes.cast(in_buf, wintypes.LPVOID)
            in_size = len(input_data)

        out_ptr = (
            ctypes.cast(output_buffer, wintypes.LPVOID)
            if output_buffer is not None else None
        )
        out_size = ctypes.sizeof(output_buffer) if output_buffer is not None else 0

        ok = ctypes.windll.kernel32.DeviceIoControl(
            handle,
            control_code,
            in_ptr,
            in_size,
            out_ptr,
            out_size,
            ctypes.byref(bytes_returned),
            None,
        )
        return bool(ok), bytes_returned.value

    def open(self) -> bool:
        """Ouvre le volume puis récupère l'identifiant et le curseur du journal."""
        volume_path = f"\\\\.\\{self.drive_letter}:"
        create_file = ctypes.windll.kernel32.CreateFileW
        create_file.restype = wintypes.HANDLE
        create_file.argtypes = (
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
            wintypes.HANDLE,
        )

        handle = create_file(
            volume_path,
            0x80000000,                 # GENERIC_READ
            0x00000001 | 0x00000002,   # SHARE_READ | SHARE_WRITE
            None,
            3,                          # OPEN_EXISTING
            0,
            None,
        )
        invalid_handle = ctypes.c_void_p(-1).value
        if not handle or handle == invalid_handle:
            error = ctypes.get_last_error()
            logger.error(
                "Impossible d'ouvrir le volume %s: (Windows error %s)",
                self.drive_letter, error,
            )
            return False

        self._handle = handle
        if not self._query_journal():
            logger.error(
                "Impossible d'interroger le journal USN de %s: "
                "vérifiez que le volume est NTFS et que le service a les droits requis.",
                self.drive_letter,
            )
            self.close()
            return False

        logger.info(
            "Journal USN ouvert sur %s: (ID=%s, NextUSN=%s)",
            self.drive_letter, self._journal_id, self._next_usn,
        )
        return True

    def _query_journal(self) -> bool:
        output = ctypes.create_string_buffer(80)
        ok, returned = self._device_io_control(
            self._handle, FSCTL_QUERY_USN_JOURNAL, None, output
        )
        if not ok or returned < 56:
            return False

        # USN_JOURNAL_DATA_V0 : JournalID, FirstUsn, NextUsn, ...
        values = struct.unpack_from("<QQQQQQQ", output.raw, 0)
        self._journal_id = values[0]
        self._next_usn = values[2]
        return True

    def read_records(self) -> List[USNRecord]:
        """Lit et parse un lot de records V2/V3, sans interpréter V4."""
        if self._handle is None:
            return []

        with self._lock:
            input_data = struct.pack(
                "<QIIQQQ",
                self._next_usn,
                0xFFFFFFFF,
                0,  # ReturnOnlyOnClose
                0,  # Timeout
                0,  # BytesToWaitFor
                self._journal_id,
            )
            output = ctypes.create_string_buffer(USN_BUFFER_SIZE)
            ok, returned = self._device_io_control(
                self._handle, FSCTL_READ_USN_JOURNAL, input_data, output
            )
            if not ok:
                error = ctypes.get_last_error()
                if error == ERROR_JOURNAL_ENTRY_DELETED:
                    logger.warning(
                        "Le curseur USN a été supprimé/expurgé; "
                        "réinitialisation du lecteur."
                    )
                    self._query_journal()
                elif error not in (0, 997):
                    logger.debug("Lecture USN échouée (Windows error %s)", error)
                return []

            data = output.raw[:returned]
            if len(data) < 8:
                return []

            self._next_usn = struct.unpack_from("<Q", data, 0)[0]
            records: List[USNRecord] = []
            offset = 8

            while offset + 8 <= len(data):
                record_length, major, minor = struct.unpack_from(
                    "<IHH", data, offset
                )
                if record_length < 8 or offset + record_length > len(data):
                    logger.debug(
                        "Record USN invalide: longueur=%s, version=%s.%s",
                        record_length, major, minor,
                    )
                    break

                try:
                    if major == 2 and record_length >= 60:
                        frn = struct.unpack_from("<Q", data, offset + 8)[0]
                        parent_frn = struct.unpack_from("<Q", data, offset + 16)[0]
                        usn = struct.unpack_from("<q", data, offset + 24)[0]
                        timestamp = struct.unpack_from("<q", data, offset + 32)[0]
                        reason = struct.unpack_from("<I", data, offset + 40)[0]
                        name_length = struct.unpack_from("<H", data, offset + 56)[0]
                        name_offset = struct.unpack_from("<H", data, offset + 58)[0]

                    elif major == 3 and record_length >= 76:
                        # V3 utilise des références de fichiers sur 128 bits.
                        frn = int.from_bytes(data[offset + 8:offset + 24], "little")
                        parent_frn = int.from_bytes(
                            data[offset + 24:offset + 40], "little"
                        )
                        usn = struct.unpack_from("<q", data, offset + 40)[0]
                        timestamp = struct.unpack_from("<q", data, offset + 48)[0]
                        reason = struct.unpack_from("<I", data, offset + 56)[0]
                        name_length = struct.unpack_from("<H", data, offset + 72)[0]
                        name_offset = struct.unpack_from("<H", data, offset + 74)[0]

                    else:
                        # V4 ne contient pas le même champ FileName.
                        offset += record_length
                        continue

                    name_start = offset + name_offset
                    name_end = name_start + name_length
                    if (
                        name_length % 2 != 0
                        or name_offset < 8
                        or name_end > offset + record_length
                    ):
                        offset += record_length
                        continue

                    name = data[name_start:name_end].decode(
                        "utf-16-le", errors="replace"
                    )
                    records.append(
                        USNRecord(
                            usn=usn,
                            frn=frn,
                            parent_frn=parent_frn,
                            reason=reason,
                            name=name,
                            timestamp=timestamp,
                            major_version=major,
                        )
                    )
                except (struct.error, ValueError, OverflowError) as exc:
                    logger.debug("Record USN ignoré: %s", exc)

                offset += record_length

            return records

    def close(self):
        if self._handle is not None:
            try:
                ctypes.windll.kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


class RansomwareMonitor:
    """
    Moniteur comportemental.

    Une alerte est déclenchée si le score atteint un seuil ou si le nombre
    d'événements distincts suivis atteint files_threshold dans time_window.
    """

    def __init__(
        self,
        on_alert: Optional[Callable[[str, str], None]] = None,
        files_threshold: int = FILES_THRESHOLD,
        time_window: int = TIME_WINDOW,
    ):
        if files_threshold < 1:
            raise ValueError("files_threshold doit être supérieur ou égal à 1")
        if time_window < 1:
            raise ValueError("time_window doit être supérieur ou égal à 1")

        self.on_alert = on_alert
        self.files_threshold = int(files_threshold)
        self.time_window = int(time_window)

        self._running = False
        self._usn_reader: Optional[USNReader] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        self._recent_modifications: Deque[RansomwareSignal] = deque()
        self._lock = threading.RLock()
        self._last_alert_time = 0.0
        self._alert_cooldown = ALERT_COOLDOWN

        self._total_alerts = 0
        self._total_files_tracked = 0
        self._total_usn_records = 0
        self._total_ignored_records = 0
        self._last_process_scan = 0.0

    def _should_track(self, filepath: str) -> bool:
        extension = os.path.splitext(filepath)[1].lower()
        return (
            extension in SURVEILLED_EXTENSIONS
            or extension in RANSOMWARE_EXTENSIONS
        )

    def _clean_window(self, now: float):
        while (
            self._recent_modifications
            and now - self._recent_modifications[0].timestamp > self.time_window
        ):
            self._recent_modifications.popleft()

    def _on_file_event(self, filepath: str, event_type: str):
        """Ajoute un événement à la fenêtre glissante et évalue le risque."""
        if not filepath or not self._should_track(filepath):
            return

        event_type = event_type.upper()
        if event_type not in {"CREATE", "MODIFY", "DELETE", "RENAME"}:
            return

        now = time.time()
        extension = os.path.splitext(filepath)[1].lower()

        if event_type == "RENAME":
            weight = (
                WEIGHT_RENAME_RANSOMWARE
                if extension in RANSOMWARE_EXTENSIONS
                else WEIGHT_RENAME_NORMAL
            )
        elif event_type == "DELETE":
            weight = WEIGHT_DELETE
        elif event_type == "MODIFY":
            weight = WEIGHT_MODIFY
        else:
            weight = WEIGHT_CREATE

        with self._lock:
            self._clean_window(now)
            self._recent_modifications.append(
                RansomwareSignal(
                    timestamp=now,
                    event_type=event_type,
                    filepath=filepath,
                    extension=extension,
                    weight=weight,
                )
            )
            self._total_files_tracked += 1

            # Le nombre de fichiers est calculé sur les chemins distincts.
            distinct_files = {
                signal.filepath.casefold()
                for signal in self._recent_modifications
            }
            total_score = sum(
                signal.weight for signal in self._recent_modifications
            )
            event_count = len(self._recent_modifications)
            ransomware_renames = sum(
                1 for signal in self._recent_modifications
                if signal.event_type == "RENAME"
                and signal.extension in RANSOMWARE_EXTENSIONS
            )

        logger.debug(
            "[RANSOM] %s: %s | score=%s | fichiers=%s",
            event_type, filepath, total_score, len(distinct_files),
        )

        if (
            len(distinct_files) >= self.files_threshold
            or total_score >= SCORE_THRESHOLD_CRITICAL
        ):
            self._trigger_alert(
                "RANSOMWARE_CONFIRMED",
                f"Activité très suspecte : score {total_score}, "
                f"{len(distinct_files)} fichiers distincts et "
                f"{ransomware_renames} renommages avec extension ransomware "
                f"dans les {self.time_window} dernières secondes.",
            )
        elif total_score >= SCORE_THRESHOLD_HIGH:
            self._trigger_alert(
                "RANSOMWARE_SUSPECTED",
                f"Score {total_score} en {self.time_window}s "
                f"sur {event_count} événements.",
            )
        elif total_score >= SCORE_THRESHOLD_MEDIUM:
            self._trigger_alert(
                "RANSOMWARE_ACTIVITY",
                f"Activité inhabituelle : score {total_score} en "
                f"{self.time_window}s.",
            )

    def _check_suspicious_processes(self):
        """Recherche les commandes Windows connues pour supprimer les sauvegardes."""
        try:
            for process in psutil.process_iter(["pid", "name", "cmdline"]):
                try:
                    command_line = " ".join(process.info.get("cmdline") or []).lower()
                    if not command_line:
                        continue

                    for suspicious in SUSPICIOUS_COMMANDS:
                        if suspicious in command_line:
                            self._trigger_alert(
                                "BACKUP_DELETION",
                                f"Commande de protection/sauvegarde suspecte : "
                                f"{suspicious}. Processus : "
                                f"{process.info.get('name')} "
                                f"(PID {process.info.get('pid')}).",
                            )
                            break
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception as exc:
            logger.debug("Erreur pendant le contrôle des processus: %s", exc)

    def _trigger_alert(self, alert_type: str, description: str):
        now = time.time()
        with self._lock:
            if now - self._last_alert_time < self._alert_cooldown:
                return
            self._last_alert_time = now
            self._total_alerts += 1

        logger.critical("🚨 RANSOMWARE : %s - %s", alert_type, description)
        if self.on_alert:
            try:
                self.on_alert(alert_type, description)
            except Exception:
                logger.exception("Erreur dans le callback d'alerte")

    def _process_usn_record(self, record: USNRecord):
        """
        Convertit un record USN en événement.

        Pour un renommage, seul RENAME_NEW_NAME est retenu : l'ancien nom
        et le nouveau nom sont deux records distincts dans le journal.
        """
        if record.is_rename:
            if not record.is_rename_new:
                self._total_ignored_records += 1
                return
            event_type = "RENAME"
        elif record.is_delete:
            event_type = "DELETE"
        elif record.is_create:
            event_type = "CREATE"
        elif record.is_modify:
            event_type = "MODIFY"
        else:
            self._total_ignored_records += 1
            return

        if not self._should_track(record.name):
            self._total_ignored_records += 1
            return

        self._on_file_event(record.name, event_type)

    def _run_usn_loop(self):
        logger.info("Surveillance ransomware (USN) démarrée.")
        while not self._stop_event.is_set():
            try:
                if self._usn_reader is None:
                    break

                records = self._usn_reader.read_records()
                self._total_usn_records += len(records)

                for record in records:
                    self._process_usn_record(record)

                now = time.monotonic()
                if now - self._last_process_scan >= 5.0:
                    self._check_suspicious_processes()
                    self._last_process_scan = now

            except Exception:
                logger.exception("Erreur dans la boucle de surveillance USN")

            self._stop_event.wait(0.5)

        logger.info("Surveillance ransomware arrêtée.")

    def start(self, paths: Optional[List[str]] = None) -> bool:
        if self._running:
            logger.warning("La surveillance ransomware est déjà active.")
            return False

        drive = "C"
        if paths:
            for path in paths:
                absolute = os.path.abspath(path)
                if len(absolute) >= 2 and absolute[1] == ":":
                    drive = absolute[0]
                    break

        logger.info("Démarrage surveillance ransomware (USN) sur %s:", drive)
        reader = USNReader(drive)
        if not reader.open():
            logger.error("Échec du démarrage du lecteur USN.")
            return False

        self._usn_reader = reader
        self._stop_event.clear()
        self._running = True
        self._thread = threading.Thread(
            target=self._run_usn_loop,
            daemon=True,
            name="MageniRansomwareMonitor",
        )
        self._thread.start()
        return True

    def stop(self):
        if not self._running:
            return

        logger.info("Arrêt de la surveillance ransomware...")
        self._stop_event.set()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        if self._thread and self._thread.is_alive():
            logger.warning(
                "Le thread USN n'a pas terminé dans le délai prévu; "
                "le handle sera conservé jusqu'à sa fin."
            )
            return

        if self._usn_reader:
            self._usn_reader.close()
            self._usn_reader = None

        self._running = False
        self._thread = None
        logger.info("Surveillance ransomware arrêtée proprement.")

    def is_running(self) -> bool:
        return self._running

    def get_statistics(self) -> dict:
        with self._lock:
            self._clean_window(time.time())
            return {
                "is_running": self._running,
                "total_alerts": self._total_alerts,
                "total_files_tracked": self._total_files_tracked,
                "total_usn_records": self._total_usn_records,
                "total_ignored_records": self._total_ignored_records,
                "watched_volume": (
                    f"{self._usn_reader.drive_letter}:"
                    if self._usn_reader else None
                ),
                "files_threshold": self.files_threshold,
                "time_window": self.time_window,
                "recent_signals": len(self._recent_modifications),
                "ransomware_renames": sum(
                    1 for signal in self._recent_modifications
                    if signal.event_type == "RENAME"
                    and signal.extension in RANSOMWARE_EXTENSIONS
                ),
            }


# ---------------------------------------------------------------------------
# Test local : vérifie le moteur de décision sans dépendre du journal NTFS.
# ---------------------------------------------------------------------------

def test_ransomware_detection_logic():
    alerts = []

    monitor = RansomwareMonitor(
        on_alert=lambda alert_type, description: alerts.append(
            (alert_type, description)
        ),
        files_threshold=5,
        time_window=10,
    )

    # Simule des événements sur des fichiers de test.
    # Cette fonction teste la logique d'alerte, pas le lecteur USN Windows.
    for index in range(6):
        monitor._on_file_event(
            f"C:\\MageniTest\\document_{index}.txt", "CREATE"
        )

    assert alerts, "Le seuil de 5 fichiers distincts n'a pas déclenché d'alerte."
    print("TEST LOGIQUE OK :", alerts[0][0])


if __name__ == "__main__":
    test_ransomware_detection_logic()
