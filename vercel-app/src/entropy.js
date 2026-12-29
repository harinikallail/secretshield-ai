export function calculateEntropy(text) {
    if (typeof text !== "string" || text.length === 0) {
        return 0;
    }

    const characters = Array.from(text);
    const frequencies = new Map();

    for (const character of characters) {
        frequencies.set(
            character,
            (frequencies.get(character) || 0) + 1
        );
    }

    let entropy = 0;

    for (const count of frequencies.values()) {
        const probability = count / characters.length;

        entropy -= probability * Math.log2(probability);
    }

    return entropy;
}
