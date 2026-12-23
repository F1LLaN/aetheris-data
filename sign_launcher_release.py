import argparse
import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)


MAX_EXE_SIZE = 1_073_741_824  # 1 ГБ
VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


def default_private_key_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")

    if not local_app_data:
        raise RuntimeError(
            "Не удалось определить LOCALAPPDATA. "
            "Укажи путь к ключу через --key."
        )

    return (
        Path(local_app_data)
        / "Aetheris"
        / "UpdateKeys"
        / "launcher_signing_private.pem"
    )


def validate_url(value: str) -> str:
    if len(value) > 2048:
        raise ValueError("Ссылка слишком длинная.")

    parsed = urlsplit(value)

    if parsed.scheme != "https":
        raise ValueError("Ссылка должна начинаться с https://")

    if not parsed.hostname:
        raise ValueError("В ссылке отсутствует адрес сервера.")

    if parsed.username or parsed.password:
        raise ValueError("Ссылка не должна содержать логин или пароль.")

    if parsed.fragment:
        raise ValueError("Ссылка не должна содержать # и фрагмент.")

    return value


def hash_file(path: Path) -> tuple[int, str]:
    if not path.is_file():
        raise FileNotFoundError(f"EXE не найден: {path}")

    if path.suffix.lower() != ".exe":
        raise ValueError("Файл обновления должен иметь расширение .exe")

    before = path.stat()

    if before.st_size <= 0:
        raise ValueError("EXE пустой.")

    if before.st_size > MAX_EXE_SIZE:
        raise ValueError("EXE больше допустимого размера: 1 ГБ.")

    digest = hashlib.sha256()
    read_size = 0

    with path.open("rb") as file:
        while True:
            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            read_size += len(chunk)

            if read_size > MAX_EXE_SIZE:
                raise ValueError("EXE больше допустимого размера: 1 ГБ.")

            digest.update(chunk)

    after = path.stat()

    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or read_size != before.st_size
    ):
        raise RuntimeError(
            "EXE изменился во время чтения. "
            "Дождись завершения сборки и повтори команду."
        )

    return read_size, digest.hexdigest()


def load_private_key(path: Path) -> Ed25519PrivateKey:
    if not path.is_file():
        raise FileNotFoundError(
            f"Закрытый ключ не найден: {path}\n"
            "Не создавай новый ключ, если старый уже используется."
        )

    data = path.read_bytes()

    try:
        key = serialization.load_pem_private_key(
            data,
            password=None,
        )
    except (ValueError, TypeError) as error:
        raise ValueError(
            "Не удалось прочитать закрытый ключ. "
            "Ожидается незашифрованный PEM-ключ Ed25519."
        ) from error

    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ключ должен быть типа Ed25519.")

    return key


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Подписание информации об обновлении Aetheris Launcher."
    )

    parser.add_argument(
        "--exe",
        required=True,
        help="Путь к готовому EXE лаунчера.",
    )

    parser.add_argument(
        "--version",
        required=True,
        help="Версия в формате X.Y.Z, например 0.6.6.",
    )

    parser.add_argument(
        "--url",
        required=True,
        help="Прямая HTTPS-ссылка на EXE в релизе.",
    )

    parser.add_argument(
        "--key",
        default=None,
        help="Путь к закрытому ключу. Обычно указывать не нужно.",
    )

    parser.add_argument(
        "--output",
        default="launcher_update.json",
        help="Куда сохранить подписанную информацию.",
    )

    args = parser.parse_args()

    if not VERSION_PATTERN.fullmatch(args.version):
        raise ValueError(
            "Версия должна быть в формате X.Y.Z, например 0.6.6."
        )

    if len(args.version) > 50:
        raise ValueError("Версия слишком длинная.")

    url = validate_url(args.url)
    exe_path = Path(args.exe).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()

    key_path = (
        Path(args.key).expanduser().resolve()
        if args.key
        else default_private_key_path()
    )

    if output_path == exe_path:
        raise ValueError("Выходной файл не должен совпадать с EXE.")

    if output_path == key_path.resolve():
        raise ValueError("Выходной файл не должен совпадать с ключом.")

    if output_path.exists():
        raise FileExistsError(
            f"Файл уже существует: {output_path}\n"
            "Выбери другое имя через --output или вручную "
            "перемести старый файл."
        )

    print("Проверяю EXE и вычисляю SHA-256...")
    size, sha256 = hash_file(exe_path)

    print("Загружаю закрытый ключ...")
    private_key = load_private_key(key_path)

    # Подписываются именно эти байты.
    # Будущий лаунчер будет проверять подпись до чтения полей.
    payload = {
        "format_version": 1,
        "app": "aetheris-launcher",
        "version": args.version,
        "url": url,
        "size": size,
        "sha256": sha256,
    }

    payload_bytes = json.dumps(
        payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    signature = private_key.sign(payload_bytes)

    envelope = {
        "format_version": 1,
        "payload_base64": base64.b64encode(payload_bytes).decode("ascii"),
        "signature_base64": base64.b64encode(signature).decode("ascii"),
    }

    encoded = (
        json.dumps(envelope, ensure_ascii=True, indent=2) + "\n"
    ).encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Режим xb не перезапишет существующий файл.
    with output_path.open("xb") as output:
        output.write(encoded)

    print()
    print("Готово!")
    print(f"Версия: {args.version}")
    print(f"Размер EXE: {size:,} байт")
    print(f"SHA-256: {sha256}")
    print(f"Подписанный файл: {output_path}")
    print()
    print("Закрытый ключ в подписанный файл не добавляется.")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"\nОшибка: {error}", file=sys.stderr)
        raise SystemExit(1)