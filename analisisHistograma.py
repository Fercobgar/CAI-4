import argparse
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from PIL import Image
from scipy.stats import entropy


BASE_DIR = Path(__file__).resolve().parent
INPUT_DIR = BASE_DIR / "imagenes"
OUTPUT_DIR = BASE_DIR / "resultados_histograma"
OUTPUT_DIR.mkdir(exist_ok=True)


def analyze_image(image_name: str) -> tuple[Path, float]:
    image_path = INPUT_DIR / image_name
    with Image.open(image_path) as image:
        grayscale = np.array(image.convert("L"))

    hist = np.histogram(grayscale.flatten(), bins=256, range=(0, 256))[0]
    entropy_value = float(entropy(hist + 1e-12))

    output_path = OUTPUT_DIR / f"histograma_{Path(image_name).stem}.png"
    plt.figure(figsize=(8, 4))
    plt.title(f"Histograma de Intensidad - {image_name}")
    plt.xlabel("Intensidad de pixeles")
    plt.ylabel("Frecuencia")
    plt.plot(hist)
    plt.tight_layout()
    plt.savefig(output_path)
    plt.close()

    return output_path, entropy_value


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera histogramas y entropia para una o varias imagenes.")
    parser.add_argument(
        "image_name",
        nargs="?",
        help="Nombre de una imagen concreta dentro de la carpeta imagenes.",
    )
    args = parser.parse_args()

    if args.image_name:
        image_names = [args.image_name]
    else:
        image_names = sorted(path.name for path in INPUT_DIR.glob("*.png"))

    if not image_names:
        raise FileNotFoundError(f"No se encontraron imagenes PNG en {INPUT_DIR}")

    print("Resultados del analisis de histograma:")
    for image_name in image_names:
        output_path, entropy_value = analyze_image(image_name)
        print(f"  - {image_name}: histograma guardado en {output_path}")
        print(f"    Entropia: {entropy_value:.6f}")


if __name__ == "__main__":
    main()
