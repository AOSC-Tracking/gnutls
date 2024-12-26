src = [
  '../../../gnulib/lib/bitset/array.c',
  '../../../gnulib/lib/bitset/vector.c',
  '../../../gnulib/lib/bitset/list.c',
  '../../../gnulib/lib/bitset/stats.c',
  '../../../gnulib/lib/bitset/table.c',
]

bitset = library('bitset', src, include_directories : incdirs)
bitset_dep = declare_dependency(include_directories : incdirs,
  link_with : bitset)
