import re
from pathlib import Path

# City at each coordinate pair, identified on a map
CITIES = {
    (35.028309, 135.753082): "Kyoto",
    (46.469391, 30.740883): "Odesa",
    (39.758949, -84.191605): "Dayton",
    (41.015137, 28.979530): "Istanbul",
    (24.466667, 54.366669): "Abu Dhabi",
    (3.140853, 101.693207): "Kuala Lumpur",
    (9.005401, 38.763611): "Addis Ababa",
    (-3.989038, -79.203560): "Loja",
    (52.377956, 4.897070): "Amsterdam",
    (41.085651, -73.858467): "Sleepy Hollow",
    (57.790001, -152.407227): "Kodiak",
    (31.205753, 29.924526): "Alexandria",
}

text = (Path(__file__).parent / "message.txt").read_text().strip()
print(re.sub(r"\(([-\d.]+), ([-\d.]+)\)", lambda m: CITIES[float(m[1]), float(m[2])][0], text))
