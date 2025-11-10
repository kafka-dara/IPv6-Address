import pyasn

# Initialize module and load IP to ASN database
# the sample database can be downloaded or built - see below
asndb = pyasn.pyasn('ipasn_20251109.dat')

# asndb.lookup('8.8.8.8')
# should return: (15169, '8.8.8.0/24'), the origin AS, and the BGP prefix it matches

print(asndb.lookup('2600:9000:20c3:ae00:9:19e2:3800:93a1') )
# returns ['130.161.0.0/16', '131.180.0.0/16', '145.94.0.0/16'], TU-Delft prefixes



# prefixes = asndb.get_as_prefixes_effective(1136)

# size = sum([2 ** (128 - int(px.split('/')[1])) for px in prefixes if ':' in px])

# print(asndb.get_as_prefixes_effective(1136) )


# print(size)

# asndb.get_as_size_v6(50266)