from shutil import disk_usage

MAX_IPA_BYTES = 4 * 1024**3
MAX_PAYLOAD_BYTES = 12 * 1024**3


def check_ipa_size(path):
    size = path.stat().st_size
    if size > MAX_IPA_BYTES:
        raise ValueError("Размер IPA превышает 4 ГиБ.")
    return size


def check_space(folder, size):
    if disk_usage(folder).free < size:
        raise ValueError("Недостаточно места на диске для обработки IPA.")


def check_usb_entries(archive):
    if any(entry.file_size >= 2**32 for entry in archive.infolist()):
        raise ValueError(
            "Для передачи по USB каждый файл внутри IPA должен быть меньше 4 ГиБ."
        )
