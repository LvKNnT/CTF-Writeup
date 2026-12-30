# International maritime signal flags, transcribed left to right from flag.png
prefix = ["papa", "india", "charlie", "oscar", "charlie", "tango", "foxtrot"]
body = ["foxtrot", "1", "alfa", "golf", "5", "alfa", "november", "delta", "5",
        "tango", "uniform", "foxtrot", "foxtrot"]


def read(flags):
    return "".join(f[0].upper() for f in flags)


print(f"{read(prefix)}{{{read(body)}}}")
