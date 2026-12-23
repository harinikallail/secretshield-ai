import math
from collections import Counter


def calculate_entropy(value):
    if not value:
        return 0.0

    length = len(value)
    frequencies = Counter(value)

    entropy = 0.0

    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


if __name__ == "__main__":
    samples = [
        "aaaaaaaaaaaaaaaa",
        "abababababababab",
        "helloworld",
        "aB7xK9mP2qR5tY8n"
    ]

    print("SecretShield AI - Entropy Analysis")
    print("-" * 40)

    for sample in samples:
        score = calculate_entropy(sample)
        print(f"{sample}: {score:.2f}")
