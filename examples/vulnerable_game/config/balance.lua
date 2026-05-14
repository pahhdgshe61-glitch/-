-- balance.lua  —  open file in shipping build, players can read & MITM with these values
local balance = {
  starting_coins = 100,
  damage = {
    pistol = 10,
    rifle = 25,
    rocket = 200,
  },
  reward_per_kill = 50,
}
return balance
