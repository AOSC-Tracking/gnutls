src = [
  'liboqs.c',
  'sha2.c',
  'sha3x4.c',
  'sha3.c',
  'rand.c',
]

liboqs = library('liboqs', src, include_directories: incdirs)
liboqs_dep = declare_dependency(include_directories: incdirs,
  link_with: liboqs)
