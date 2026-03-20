import json
import base64


def write_encrypted_file(filepath, metadata, ciphertext):
    # Convert binary fields to base64
    metadata["salt"] = base64.b64encode(metadata["salt"]).decode()
    metadata["nonce"] = base64.b64encode(metadata["nonce"]).decode()

    header = json.dumps(metadata)

    with open(filepath, "wb") as f:
        f.write(header.encode() + b"\n")  # header line
        f.write(ciphertext)


def read_encrypted_file(filepath):
    with open(filepath, "rb") as f:
        header = f.readline()
        ciphertext = f.read()

    metadata = json.loads(header.decode())

    # Decode base64 back to bytes
    metadata["salt"] = base64.b64decode(metadata["salt"])
    metadata["nonce"] = base64.b64decode(metadata["nonce"])

    return metadata, ciphertext


# Existing simple file functions
def read_file(filepath):
    with open(filepath, "rb") as f:
        return f.read()


def write_file(filepath, data):
    with open(filepath, "wb") as f:
        f.write(data)
