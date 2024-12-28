src = [
  'structure.c',
  'gstr.c',
  'decoding.c',
  'element.c',
  'errors.c',
  'coding.c',
  'parser_aux.c',
  'version.c',
]

minitasn1 = library('minitasn1', src, include_directories: incdirs)
minitasn1_dep = declare_dependency(include_directories: incdirs,
  link_with: minitasn1)
