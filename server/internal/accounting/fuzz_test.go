package accounting

import "testing"

// FuzzQBXML reads what QuickBooks Desktop's connector hands back for a request.
func FuzzQBXML(f *testing.F) {
	f.Add(`<?xml version="1.0"?><QBXML><QBXMLMsgsRs><InvoiceAddRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="Status OK"><InvoiceRet><TxnID>1-1</TxnID><RefNumber>1001</RefNumber></InvoiceRet></InvoiceAddRs></QBXMLMsgsRs></QBXML>`)
	f.Add(`<QBXML><QBXMLMsgsRs><CustomerAddRs requestID="1" statusCode="3100" statusSeverity="Error" statusMessage="The name is already in use."/></QBXMLMsgsRs></QBXML>`)
	f.Add(`<QBXML><QBXMLMsgsRs><ItemQueryRs statusCode="0" statusSeverity="Info"><ItemServiceRet><ListID>80000001-1</ListID><Name>Labor</Name></ItemServiceRet></ItemQueryRs></QBXMLMsgsRs></QBXML>`)
	f.Fuzz(func(t *testing.T, resp string) {
		_, _ = parseQBXML(resp)
	})
}
