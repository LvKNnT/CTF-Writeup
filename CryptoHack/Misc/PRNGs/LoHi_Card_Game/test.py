def b52_to_int(inp):
    res = 0
    mult = 1
    for num in inp:
        res += num * mult
        mult *= 52
    
    return res

def rebase(n, b=52):
    if n < b:
        return [n]
    else:
        return [n % b] + rebase(n//b, b)

output = [10, 10, 29, 13, 49, 12, 32, 22, 14, 35, 23]

VALUES = ['Ace', 'Two', 'Three', 'Four', 'Five', 'Six',
          'Seven', 'Eight', 'Nine', 'Ten', 'Jack', 'Queen', 'King']
SUITS = ['Clubs', 'Hearts', 'Diamonds', 'Spades']

def card_to_int(card):
    value, suit = card.split(' of ')
    value_index = VALUES.index(value)
    suit_index = SUITS.index(suit)
    return suit_index * 13 + value_index

print(card_to_int("Seven of Spades"))
print(rebase(1644585917902591473))