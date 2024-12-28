src = [
  'keys-win.c',
  'ktls.c',
  'certs.c',
  'threads.c',
  'fastopen.c',
  'sockets.c',
  'keys-dummy.c',
]

system = library('system', src, include_directories: incdirs)
system_dep = declare_dependency(include_directories: incdirs,
  link_with: system)
