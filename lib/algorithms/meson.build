src = [
  'sign.c',
  'protocols.c',
  'cert_types.c',
  'groups.c',
  'mac.c',
  'kx.c',
  'publickey.c',
  'ciphersuites.c',
  'ecc.c',
  'secparams.c',
  'ciphers.c',
]

algorithms = library('algorithms', src, include_directories: incdirs)
algorithms_dep = declare_dependency(include_directories: incdirs,
  link_with: algorithms)
