src = [
  '../../../gnulib/lib/unimetadata/u-version.c',
]

unimetadata = library('unimetadata', src, include_directories : incdirs)
unimetadata_dep = declare_dependency(include_directories : incdirs,
  link_with : unimetadata)
