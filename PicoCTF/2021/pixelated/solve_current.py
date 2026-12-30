from pathlib import Path

import numpy as np
from PIL import Image

HERE = Path(__file__).parent
a, b = (np.array(Image.open(HERE / f"scrambled{i}.png").convert("RGB")) for i in (1, 2))
Image.fromarray(a + b).save(HERE / "flag.png")  # uint8 addition wraps mod 256
print("wrote flag.png", a.shape)
