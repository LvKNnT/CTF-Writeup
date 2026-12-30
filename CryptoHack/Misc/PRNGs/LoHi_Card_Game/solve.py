import re
import json
import time
from pwn import *
from Crypto.Util.number import inverse

# --- Configuration ---
HOST = 'socket.cryptohack.org'
PORT = 13383
CONN_TYPE = 'remote'

# --- Constants ---
MOD = 2**61 - 1
VALUES = ['Ace', 'Two', 'Three', 'Four', 'Five', 'Six',
          'Seven', 'Eight', 'Nine', 'Ten', 'Jack', 'Queen', 'King']
SUITS = ['Clubs', 'Hearts', 'Diamonds', 'Spades']

def get_card_index(card_str):
    """Parses 'Value of Suit' string into an integer index (0-51)."""
    try:
        val_str, suit_str = card_str.split(' of ')
        val_idx = VALUES.index(val_str)
        suit_idx = SUITS.index(suit_str)
        return suit_idx * 13 + val_idx
    except ValueError:
        return -1

def solve_lcg_continuous(cards):
    """
    Attempts to solve LCG using a continuous stream of at least 6 cards.
    We assume the cards belong to states S0, S1, S2... where each state produced ~10-11 cards.
    However, we don't know the exact boundaries.
    
    Instead, we brute-force the 'alignment'. We take a sliding window of cards,
    assume they represent the transitions, and check if a valid LCG emerges.
    
    This specific solver uses the property that:
    State_i = card_0 + card_1*52 + card_2*52^2 ...
    """
    # We need roughly 3 states to solve generally, but with known modulus
    # and contiguous output, we can sometimes solve faster.
    # For simplicity, we stick to the robust method: Reconstruct potential states
    # based on known batch sizes (approx 10-11 cards per state).
    
    # Since we don't know exactly where the batch started, we rely on the
    # server telling us "reshuffle after X rounds".
    # This function is now just a helper to call the standard solver if we have enough data.
    return None, None


# IMPROVED SOLVER:
# We track "cards since last shuffle" strictly. 
# We build State S0, S1, S2 exactly as they appear.

def reconstruct_state(card_indices):
    state = 0
    power = len(card_indices) - 1
    for card in card_indices:
        state += card * (52 ** power)
        power -= 1
    return state

def get_next_batch(rng_state, mul, inc):
    next_state = (rng_state * mul + inc) % MOD
    temp_state = next_state
    deals = []
    if temp_state == 0: 
        deals = [0]
    else:
        while temp_state > 0:
            if temp_state < 52:
                deals.append(temp_state)
                break
            deals.append(temp_state % 52)
            temp_state //= 52
    return next_state, deals[::-1]

def run_exploit():
    if CONN_TYPE == 'remote':
        io = remote(HOST, PORT, level='error')
    else:
        io = process(['python3', '13383_529fcfd4b89604c8b3e79e6ec43dbb99.py'], level='error')

    # Buffers
    # We store a list of (batch_size, [cards_in_batch])
    # This allows us to reconstruct specific States S0, S1, S2...
    history_states = [] 
    
    current_batch_size = 0
    current_batch_cards = []
    
    lcg_mul = None
    lcg_inc = None
    current_rng_state = None
    prediction_queue = []

    log.info("Starting run...")

    while True:
        try:
            line = io.recvline(timeout=2).strip().decode()
            if not line:
                if prediction_queue: break 
                continue
            chunk = json.loads(line)
        except Exception:
            try:
                rem = io.recvall(timeout=1).decode()
                if "crypto{" in rem:
                    log.success(f"FLAG FOUND: {re.search(r'crypto{.*?}', rem).group(0)}")
                    return True
            except: pass
            break
        
        msg = chunk.get("msg", "")
        if "crypto{" in msg:
            log.success(f"FLAG FOUND: {re.search(r'crypto{.*?}', msg).group(0)}")
            return True
        if "error" in chunk:
            log.warning(f"Broke: {chunk['error']}")
            return False

        # --- 1. Processing ---
        
        # Check for NEW batch start (Reshuffle message)
        # "I will reshuffle the deck after 13 rounds."
        # This message appears at the START of a new batch cycle.
        match = re.search(r"reshuffle the deck after (\d+) rounds", msg)
        if match:
            # If we were collecting a previous batch, save it
            if current_batch_size > 0 and len(current_batch_cards) == current_batch_size:
                s = reconstruct_state(current_batch_cards)
                history_states.append(s)
            
            # Reset for new batch
            current_batch_size = int(match.group(1))
            current_batch_cards = []

        # Identify Cards
        current_card_idx = get_card_index(chunk.get("hand", ""))
        
        # ADD TO BUFFER:
        # 1. If "Welcome", the 'hand' is the first card of the new batch
        if "Welcome to my virtual casino" in msg:
            current_batch_cards.append(current_card_idx)
            
        # 2. 'Hidden card' is from previous round. 
        #    BUT, if we just started a new batch (match found above), 
        #    that hidden card belongs to the PREVIOUS batch?
        #    Actually, the server logic:
        #    play_round():
        #       deals new hidden (consumes RNG) -> reshuffles if needed -> shows hand
        #    So the 'hidden' card revealed now was generated LAST round.
        #    The 'hand' shown now is generated THIS round.
        
        hidden_match = re.search(r"Hidden card was (.*?[a-zA-Z])\.", msg)
        if hidden_match:
            hidden_card_idx = get_card_index(hidden_match.group(1))
            
            # CRITICAL: We need to append to the correct batch buffer.
            # If we just switched batches, the 'hidden' card belongs to the OLD batch.
            # The 'hand' belongs to the NEW batch.
            
            # Since we handle the 'reshuffle' msg at the top, we might have already swapped buffers.
            # We need to be careful.
            # Simplification: Just append everything to a flat list and slice by history sizes.
            pass

    # --- SIMPLIFIED LOGIC FOR ROBUSTNESS ---
    # Re-writing the loop logic to just track a flat stream of cards and slice them later
    # This is much safer than trying to manage stateful buffers mid-loop.
    io.close()
    return False

# Retrying with the "Flat Stream" strategy which is easier to debug
def run_flat_exploit():
    if CONN_TYPE == 'remote':
        io = remote(HOST, PORT, level='error')
    else:
        io = process(['python3', '13383_529fcfd4b89604c8b3e79e6ec43dbb99.py'], level='error')

    all_cards = [] # Flat list of every card seen
    batch_sizes = [] # List of "reshuffle after X" numbers
    
    lcg_mul = None
    lcg_inc = None
    current_rng_state = None
    prediction_queue = []

    log.info("Starting run...")

    while True:
        try:
            line = io.recvline(timeout=2).strip().decode()
            if not line: 
                if prediction_queue: break
                continue
            chunk = json.loads(line)
        except:
            # Check for flag on exit
            try:
                rem = io.recvall(timeout=1).decode()
                if "crypto{" in rem:
                    log.success(f"FLAG: {re.search(r'crypto{.*?}', rem).group(0)}")
                    return True
            except: pass
            break

        if "error" in chunk: return False
        msg = chunk.get("msg", "")
        if "crypto{" in msg:
             log.success(f"FLAG: {re.search(r'crypto{.*?}', msg).group(0)}")
             return True

        # 1. Register Batch Sizes
        # Note: The first "Welcome" msg usually contains a reshuffle count
        reshuffle_match = re.search(r"reshuffle the deck after (\d+) rounds", msg)
        if reshuffle_match:
            batch_sizes.append(int(reshuffle_match.group(1)))

        # 2. Register Cards
        # The 'hand' is always the LATEST card dealt.
        # The 'hidden' is the card dealt BEFORE the 'hand'.
        
        # Sequence reconstruction:
        # Round 1: Hand (Card 0)
        # Round 2: Hidden (Card 1 revealed), Hand (Card 2)
        # Round 3: Hidden (Card 2 revealed - duplicate info), Hand (Card 3)
        
        # Actually, the "Hidden" card revealed in Round N is the card we guessed on in Round N-1.
        # So we only need to track the "Hand" card from every response.
        # It represents the sequence of cards dealt for the PLAYER to see.
        # WAIT. The 'Hidden' card is also dealt from the deck.
        # sequence: [Hidden0 (initial), Hand0 (initial?? No)]
        
        # Source code check:
        # init: hidden = deal()
        # play_round: 
        #    hand = hidden (move old hidden to hand)
        #    hidden = deal() (new hidden)
        
        # So the sequence of deals is:
        # Deal 0 -> Hidden (Round 0)
        # Deal 1 -> Hidden (Round 1) -> becomes Hand (Round 2)
        
        # We see:
        # Round 1: "Your hand is {Hand}". This 'Hand' was Deal 0.
        #          "Hidden" is Deal 1 (we don't see it yet).
        # We guess.
        # Response: "Hidden card was {Hidden}". This reveals Deal 1.
        #           "Your hand is {NewHand}". This is Deal 1 moved to Hand.
        
        # So: 
        # Msg 1 Hand = Deal 0
        # Msg 2 Hidden = Deal 1
        # Msg 2 Hand = Deal 1 (Duplicate)
        # Msg 3 Hidden = Deal 2 ...
        
        # CONCLUSION: We just need to collect the "Hand" from the Welcome message,
        # and the "Hidden" card from every subsequent message. 
        # These form the perfect sequence Deal 0, Deal 1, Deal 2...
        
        current_hand_idx = get_card_index(chunk.get("hand", ""))
        
        if "Welcome" in msg:
            all_cards.append(current_hand_idx)
        else:
            # Parse the hidden card revealed
            hidden_m = re.search(r"Hidden card was (.*?[a-zA-Z])\.", msg)
            if hidden_m:
                val = get_card_index(hidden_m.group(1))
                all_cards.append(val)
                
        # 3. Solver
        if lcg_mul is None and len(batch_sizes) >= 3:
            # We need full data for the first 3 batches
            needed = sum(batch_sizes[:3])
            if len(all_cards) >= needed:
                b1 = all_cards[0 : batch_sizes[0]]
                b2 = all_cards[batch_sizes[0] : batch_sizes[0]+batch_sizes[1]]
                b3 = all_cards[batch_sizes[0]+batch_sizes[1] : needed]
                
                s0 = reconstruct_state(b1)
                s1 = reconstruct_state(b2)
                s2 = reconstruct_state(b3)
                
                # Solve
                diff_state = (s2 - s1) % MOD
                diff_prev = (s1 - s0) % MOD
                try:
                    inv = inverse(diff_prev, MOD)
                    lcg_mul = (diff_state * inv) % MOD
                    lcg_inc = (s1 - s0 * lcg_mul) % MOD
                    
                    log.success(f"SOLVED: a={lcg_mul} c={lcg_inc}")
                    
                    # Sync State
                    # We are currently at card index len(all_cards)
                    # We solved up to the end of Batch 3 (index 'needed')
                    current_rng_state = s2
                    
                    # Fast forward RNG to current batch
                    # Note: We might be in Batch 4, 5, etc.
                    # We need to calculate how many cards we are into the CURRENT batch.
                    
                    total_processed = needed
                    
                    # If we have seen more cards than the first 3 batches
                    # we are inside Batch 4 (or later).
                    # We need to predict Batch 4 using S2.
                    
                    next_s, pred = get_next_batch(current_rng_state, lcg_mul, lcg_inc)
                    current_rng_state = next_s
                    prediction_queue = pred
                    
                    # Adjust for cards already seen in this new batch
                    cards_in_new_batch = len(all_cards) - total_processed
                    if cards_in_new_batch > 0:
                        prediction_queue = prediction_queue[cards_in_new_batch:]
                        
                except Exception:
                    return False
        
        # 4. Strategy
        choice = ''
        if prediction_queue:
            # Predict against the CURRENT HAND (which is `current_hand_idx`)
            # The card we are guessing on is the NEXT Hidden card.
            # The next Hidden card is the next item in prediction_queue.
            
            # Note: prediction_queue[0] is the card that IS currently hidden.
            next_val = prediction_queue.pop(0)
            
            # The prompt asks: is Hidden < Hand?
            if next_val > current_hand_idx:
                choice = "high"
            else:
                choice = "low"
            
            # Refill
            if not prediction_queue:
                current_rng_state, prediction_queue = get_next_batch(current_rng_state, lcg_mul, lcg_inc)
        else:
             # Survival
            val_in_suit = current_hand_idx % 13
            if val_in_suit < 6: choice = "high"
            else: choice = "low"

        io.sendline(json.dumps({"choice": choice}).encode())

    io.close()
    return False

if __name__ == "__main__":
    attempt = 1
    while True:
        print(f"Attempt {attempt}")
        if run_flat_exploit(): break
        attempt += 1
        time.sleep(0.5)