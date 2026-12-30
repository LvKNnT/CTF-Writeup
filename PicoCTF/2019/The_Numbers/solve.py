# Transcribed from the_numbers.png
prefix = [16, 9, 3, 15, 3, 20, 6]
body = [20, 8, 5, 14, 21, 13, 2, 5, 18, 19, 13, 1, 19, 15, 14]


def letters(nums):
    return "".join(chr(64 + n) for n in nums)


print(f"{letters(prefix)}{{{letters(body)}}}")
