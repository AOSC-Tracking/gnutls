src = [
  'hex.c',
  'randomart.c',
]

extras = library('extras', src, include_directories: incdirs)
extras_dep = declare_dependency(include_directories: incdirs,
  link_with: extras)
