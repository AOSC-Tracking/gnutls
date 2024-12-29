src = [
  # 'keys-win.c', For windows.
  'ktls.c',
  'certs.c',
  'threads.c',
  'fastopen.c',
  'sockets.c',
  # 'keys-dummy.c',  not sure for what.
]

system = library('system', src, include_directories: incdirs)
system_dep = declare_dependency(include_directories: incdirs,
  link_with: system)
