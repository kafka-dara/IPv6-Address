from odps.udf import annotate
import ipaddress


@annotate("string,string->bigint")
class SampleUDF(object):

    def evaluate(self, adress, prefix):
        tmp = prefix.split('/')
        if len(tmp) != 2:
            return 0
        prefix_address = tmp[0]
        prefix_length = tmp[1]
        if not prefix_length.isnumeric():
            return 0
        if int(prefix_length) > 128:
            prefix_length = '48'
        network_a = ipaddress.IPv6Network("{}/{}".format(prefix_address, prefix_length), strict=False)
        network_b = ipaddress.IPv6Network("{}/{}".format(adress, prefix_length), strict=False)

        if network_a == network_b:
            return 1
        return 0