// --- Import Required Tools ---
const fs = require('fs').promises; // Use 'promises' for modern async/await
const crypto = require('crypto');
const { simpleParser } = require('mailparser');

/**
 * Task 1: Load the "Banned List" from the text file
 * This reads the file and stores all hashes in a fast-lookup Set.
 */
async function loadSignatures(filePath) {
  try {
    const data = await fs.readFile(filePath, 'utf8');
    const hashes = data.split('\n') // Split the file by each line
                       .map(line => line.trim()) // Remove any whitespace
                       .filter(line => line.length > 0); // Ignore empty lines
    
    // We convert all hashes to lowercase to ensure a consistent match
    return new Set(hashes.map(hash => hash.toLowerCase()));

  } catch (error) {
    console.error(`Error loading signature file ${filePath}: ${error.message}`);
    process.exit(1); // Exit the program if we can't load the list
  }
}

/**
 * Task 2: Calculate the "Fingerprint" for any file content
 * This takes the attachment data and returns its SHA-256 hash.
 */
function getSha256Hash(fileBuffer) {
  const hash = crypto.createHash('sha256');
  hash.update(fileBuffer);
  return hash.digest('hex');
}

/**
 * Task 3: The Main Scanner Engine
 * This reads, parses, and loops through the email attachments.
 */
async function scanEmail(emlFilePath, signatureSet) {
  try {
    const emailData = await fs.readFile(emlFilePath);
    const parsedEmail = await simpleParser(emailData);

    console.log(`=================================================`);
    console.log(`Scanning Email: ${parsedEmail.subject || '(No Subject)'}`);
    console.log(`=================================================`);

    if (!parsedEmail.attachments || parsedEmail.attachments.length === 0) {
      console.log("No attachments found. Email is safe.");
      return;
    }

    console.log(`Found ${parsedEmail.attachments.length} attachment(s):\n`);

    let virusFound = false;

    // This is the main loop!
    for (const attachment of parsedEmail.attachments) {
      const fileHash = getSha256Hash(attachment.content);
      
      // The "Security Check" happens here
      // We check the lowercase hash against our lowercase list
      if (signatureSet.has(fileHash.toLowerCase())) {
        console.log(`🚨 VIRUS DETECTED! 🚨`);
        console.log(`   File: ${attachment.filename}`);
        console.log(`   Hash: ${fileHash}\n`);
        virusFound = true;
      } else {
        console.log(`✅ SAFE`);
        console.log(`   File: ${attachment.filename}\n`);
      }
    }

    if (virusFound) {
      console.log("Scan complete. Malicious attachments were found.");
    } else {
      console.log("Scan complete. All attachments are safe.");
    }

  } catch (error) {
    console.error(`Could not scan email ${emlFilePath}: ${error.message}`);
  }
}

/**
 * Task 4: The "Start Button" for the Program
 * This part gets the file names from the terminal and runs the scanner.
 */
(async () => {
  // 1. Define file paths
  const signatureFilePath = 'virus_signatures.txt';

  // 2. Get the email file to scan from the command line argument
  // process.argv[2] is the *third* item the user types
  // (node) (scanner.js) (email_to_check.eml)
  const emailToScan = process.argv[2]; 

  if (!emailToScan) {
    console.error("Please provide the path to the .eml file you want to scan.");
    console.log("Usage: node scanner.js <path_to_email.eml>");
    process.exit(1);
  }

  // 3. Load the signatures
  const signatures = await loadSignatures(signatureFilePath);

  // 4. Run the scanner
  await scanEmail(emailToScan, signatures);
})();