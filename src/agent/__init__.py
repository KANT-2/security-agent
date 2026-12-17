import warnings

# asyncssh still refers to DSA keys, which cryptography warns about when asyncssh is imported. The
# agent never uses DSA keys, and the warning would be printed by every command.
warnings.filterwarnings("ignore", message="DSA is deprecated", module=r"asyncssh\.")
