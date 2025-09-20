#include <pcap.h>
#include <stdbool.h>
#include <stdio.h>
#include <libnet.h>

void usage() {
	printf("syntax: pcap-test <interface>\n");
	printf("sample: pcap-test wlan0\n");
}

typedef struct {
	char* dev_;
} Param;

Param param = {
	.dev_ = NULL
};

u_int16_t ntohs(u_int16_t sibal) {
    return (sibal >> 8) | (sibal << 8);
}

void print_eth(const u_char* eth) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x", eth[0], eth[1], eth[2], eth[3], eth[4], eth[5]);
}

void print_ip(const u_char* ip) {
    printf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
}

void print_payload(const u_char* payload, int len) {
    int i, sibal;
    if (len > 20) {
    	sibal = 20;
	}
	else {
    	sibal = len;
	}

    for (i = 0; i < sibal; i++) {
        printf("%02x ", payload[i]);
    }
    printf("\n");
}

bool parse(Param* param, int argc, char* argv[]) {
	if (argc != 2) {
		usage();
		return false;
	}
	param->dev_ = argv[1];
	return true;
}

int main(int argc, char* argv[]) {
	if (!parse(&param, argc, argv))
		return -1;

	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);
	if (pcap == NULL) {
		fprintf(stderr, "pcap_open_live(%s) return null - %s\n", param.dev_, errbuf);
		return -1;
	}

	while (true) {
		struct pcap_pkthdr* header;
		const u_char* packet;
		int res = pcap_next_ex(pcap, &header, &packet);
		if (res == 0) continue;
		if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
			printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
			break;
		}
		const u_char* eth_hdr = packet;

		const u_char* ip_hdr = eth_hdr + 14;
		u_int8_t ip_tos= ip_hdr[9];
		if (ip_tos != 6) {
            continue;
        }

	const u_int8_t ip_hdr_len = 20;

	const u_char* tcp_hdr = ip_hdr + ip_hdr_len;
	const u_int8_t tcp_hdr_len = 20;

	u_int16_t total_len = ntohs(*(u_int16_t*)(ip_hdr + 2));
        u_int16_t payload_len = total_len - ip_hdr_len - tcp_hdr_len;
        const u_char* payload = tcp_hdr + tcp_hdr_len;

	printf("src eth : ");
        print_eth(eth_hdr + 6);
        printf(" | dst eth : ");
        print_eth(eth_hdr);
        printf("\n");
        printf("src ip : ");
        print_ip(ip_hdr + 12);
        printf(" | dst ip : ");
        print_ip(ip_hdr + 16);
        printf("\n");
        printf("src port : %d | dst port : %d\n", ntohs(*(u_int16_t*)(tcp_hdr)), ntohs(*(u_int16_t*)(tcp_hdr + 2)));
        printf("payload: ");
        print_payload(payload, payload_len);
	}
	

	pcap_close(pcap);
}


