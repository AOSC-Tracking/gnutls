src = [
  'cryptodev-gcm.c',
  'afalg.c',
  'cryptodev.c',
  'accelerated.c',
]

accelerated = library('accelerated', src, include_directories: incdirs)
accelerated_dep = declare_dependency(include_directories: incdirs,
  link_with: accelerated)
