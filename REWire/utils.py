from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtensionOID

__all__ = ["hex_dump", "print_cert", "print_csr"]


def hex_dump(data):
    """Format bytes as 16-byte rows with offsets and an ASCII column."""
    lines = []
    for offset in range(0, len(data), 16):
        block = data[offset:offset + 16]
        octets = " ".join(f"{octet:02X}" for octet in block)
        ascii_text = "".join(chr(octet) if 33 <= octet <= 126 else "." for octet in block)
        lines.append(f"{offset:04X}  {octets:<48} {ascii_text}\n")
    return "".join(lines)


def _oid_label(oid):
    return getattr(oid, "_name", None) or oid.dotted_string


def _print_pem(value):
    for line in value.public_bytes(Encoding.PEM).decode("ascii").splitlines():
        print(f"    {line}")
    print()


def _print_name(label, name):
    print(f"    - {label}:")
    for attribute in name:
        print(f"        - {_oid_label(attribute.oid)} = {attribute.value}")


def _is_ca(value):
    try:
        return value.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except x509.ExtensionNotFound:
        return False


def _print_signature(value):
    signature = value.signature
    print("    - signature:")
    print(f"        - Algorithm: {_oid_label(value.signature_algorithm_oid)}")
    print(f"        - Len:       {len(signature)}")
    for offset in range(0, len(signature), 18):
        print(f"        {signature[offset:offset + 18].hex(':').upper()}")


def print_cert(crt):
    """Print a certificate's PEM representation and details."""
    print("Retrieved Server Certificate:")
    _print_pem(crt)
    serial = crt.serial_number
    serial_bytes = serial.to_bytes(max(1, (serial.bit_length() + 7) // 8), "big")
    try:
        valid_from, valid_to = crt.not_valid_before_utc, crt.not_valid_after_utc
    except AttributeError:
        valid_from, valid_to = crt.not_valid_before, crt.not_valid_after

    print(f"    - {crt.version}")
    print(f"    - Serial Number: {serial_bytes.hex(':').upper()}")
    print(f"    - {_oid_label(crt.signature_algorithm_oid)}")
    print(f"    - Valid from: ({valid_from}) to: ({valid_to})")
    _print_name("Issuer", crt.issuer)
    _print_name("Subject", crt.subject)
    print(f"    - CA cert: {_is_ca(crt)}")
    _print_signature(crt)


def print_csr(CSR):
    """Print a certificate signing request and its optional alternative names."""
    _print_pem(CSR)
    print(f"    - {_oid_label(CSR.signature_algorithm_oid)}")
    _print_name("Subject", CSR.subject)
    try:
        names = CSR.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        pass
    else:
        print("    - Subject Alternative Names:")
        for name in names:
            label = "iPAddress" if isinstance(name, x509.IPAddress) else type(name).__name__
            print(f"        - {label}: {name.value}")
    print(f"    - CA cert: {_is_ca(CSR)}")
    _print_signature(CSR)
