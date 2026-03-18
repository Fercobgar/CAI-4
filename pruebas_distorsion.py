from pathlib import Path

import numpy as np
from PIL import Image, ImageFilter


BASE_DIR = Path(__file__).resolve().parent
INPUT_DIR = BASE_DIR / "imagenes"
OUTPUT_DIR = BASE_DIR / "resultados_distorsion"
OUTPUT_DIR.mkdir(exist_ok=True)


def load_image(image_path: Path) -> np.ndarray:
    with Image.open(image_path) as image:
        return np.array(image.convert("RGB"), dtype=np.uint8)


def save_image(image: np.ndarray, output_path: Path) -> None:
    Image.fromarray(image).save(output_path)


def salt_and_pepper_noise(image: np.ndarray, amount: float = 0.02) -> np.ndarray:
    noisy = image.copy()
    rows, cols, _ = noisy.shape
    num_pixels = int(amount * rows * cols)

    salt_coords = (
        np.random.randint(0, rows, num_pixels),
        np.random.randint(0, cols, num_pixels),
    )
    pepper_coords = (
        np.random.randint(0, rows, num_pixels),
        np.random.randint(0, cols, num_pixels),
    )

    noisy[salt_coords] = 255
    noisy[pepper_coords] = 0
    return noisy


def gaussian_noise(image: np.ndarray, mean: float = 0.0, sigma: float = 15.0) -> np.ndarray:
    noise = np.random.normal(mean, sigma, image.shape)
    noisy = np.clip(image.astype(np.float32) + noise, 0, 255)
    return noisy.astype(np.uint8)


def gaussian_blur(image: np.ndarray, radius: float = 2.0) -> np.ndarray:
    pil_image = Image.fromarray(image)
    return np.array(pil_image.filter(ImageFilter.GaussianBlur(radius=radius)), dtype=np.uint8)


def resize_image(image: np.ndarray, width: int = 800) -> np.ndarray:
    pil_image = Image.fromarray(image)
    aspect_ratio = pil_image.height / pil_image.width
    height = int(width * aspect_ratio)
    return np.array(pil_image.resize((width, height), Image.Resampling.BILINEAR), dtype=np.uint8)


def run_test(name: str, image_name: str, transforms: list[tuple[str, dict]]) -> Path:
    image = load_image(INPUT_DIR / image_name)
    for transform_name, params in transforms:
        if transform_name == "salt_and_pepper_noise":
            image = salt_and_pepper_noise(image, **params)
        elif transform_name == "gaussian_noise":
            image = gaussian_noise(image, **params)
        elif transform_name == "gaussian_blur":
            image = gaussian_blur(image, **params)
        elif transform_name == "resize_image":
            image = resize_image(image, **params)
        else:
            raise ValueError(f"Transformacion no soportada: {transform_name}")

    output_path = OUTPUT_DIR / name
    save_image(image, output_path)
    return output_path


def main() -> None:
    outputs = [
        run_test(
            "Prueba1_Fichero1_sp_gaussian_blur.png",
            "Fichero1.png",
            [
                ("salt_and_pepper_noise", {"amount": 0.02}),
                ("gaussian_noise", {"sigma": 15.0}),
                ("gaussian_blur", {"radius": 2.0}),
            ],
        ),
        run_test(
            "Prueba2_Fichero1_sp_resize_blur.png",
            "Fichero1.png",
            [
                ("salt_and_pepper_noise", {"amount": 0.02}),
                ("resize_image", {"width": 800}),
                ("gaussian_blur", {"radius": 2.0}),
            ],
        ),
        run_test(
            "Prueba3_Fichero3_sp_gaussian_resize.png",
            "Fichero3.png",
            [
                ("salt_and_pepper_noise", {"amount": 0.02}),
                ("gaussian_noise", {"sigma": 15.0}),
                ("resize_image", {"width": 800}),
            ],
        ),
        run_test(
            "Prueba4_Fichero3_blur_gaussian_resize.png",
            "Fichero3.png",
            [
                ("gaussian_blur", {"radius": 2.0}),
                ("gaussian_noise", {"sigma": 15.0}),
                ("resize_image", {"width": 800}),
            ],
        ),
        run_test(
            "Prueba5_Fichero4_sp_gaussian_blur.png",
            "Fichero4.png",
            [
                ("salt_and_pepper_noise", {"amount": 0.03}),
                ("gaussian_noise", {"sigma": 12.0}),
                ("gaussian_blur", {"radius": 1.5}),
            ],
        ),
        run_test(
            "Prueba6_Fichero4_blur_resize_gaussian.png",
            "Fichero4.png",
            [
                ("gaussian_blur", {"radius": 2.0}),
                ("resize_image", {"width": 800}),
                ("gaussian_noise", {"sigma": 10.0}),
            ],
        ),
        run_test(
            "Prueba7_Fichero5_sp_resize_gaussian.png",
            "Fichero5.png",
            [
                ("salt_and_pepper_noise", {"amount": 0.02}),
                ("resize_image", {"width": 800}),
                ("gaussian_noise", {"sigma": 15.0}),
            ],
        ),
        run_test(
            "Prueba8_Fichero5_blur_gaussian_resize.png",
            "Fichero5.png",
            [
                ("gaussian_blur", {"radius": 2.5}),
                ("gaussian_noise", {"sigma": 15.0}),
                ("resize_image", {"width": 800}),
            ],
        ),
    ]

    print("Pruebas de distorsion completadas:")
    for output in outputs:
        print(f"  - {output}")


if __name__ == "__main__":
    main()
