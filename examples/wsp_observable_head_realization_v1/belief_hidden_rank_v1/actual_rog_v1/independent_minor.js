function verifyMinorIndependent(cert){
 const P=65537n;let assertions=0,wordConversions=0,updates=0;
 function need(v,s){assertions++;if(!v)throw Error(s);}
 function mod(x){let r=x%P;return r<0n?r+P:r;}
 function pow(x,n){let y=1n;x=mod(x);while(n>0n){if(n&1n)y=mod(y*x);x=mod(x*x);n>>=1n;}return y;}
 function residue(le){
   need(typeof le==="string"&&/^[0-9a-f]{16}$/.test(le),"word hex");
   const big="0x"+le.match(/../g).reverse().join("");const w=BigInt(big),mag=w&((1n<<63n)-1n);
   need(mag<=0x3ff0000000000000n,"tanh word");const e=Number((mag>>52n)&2047n),f=mag&((1n<<52n)-1n);
   const numerator=e?((1n<<52n)|f):f,exponent=e?e-1075:-1074;
   const signed=w>>63n?-numerator:numerator;wordConversions++;
   if(exponent>=0)return mod(signed*(1n<<BigInt(exponent)));
   const denominator=(1n<<BigInt(-exponent));return mod(signed*pow(denominator,P-2n));
 }
 need(cert.prime===65537&&cert.width===48&&cert.rank_lower_bound===48&&cert.selected_rows.length===48,"fixed width/rank");
 for(let d=2;d*d<=65537;d++)need(65537%d!==0,"odd prime proof");
 need(JSON.stringify(cert.minor_columns)===JSON.stringify(Array.from({length:48},(_,i)=>i)),"all columns");
 const matrix=cert.selected_rows.map(r=>{
   need(r.anchor_48_words_le_hex.length===48&&r.member_48_words_le_hex.length===48&&r.original_residues.length===48,"row extents");
   return r.original_residues.map((v,j)=>{need(Number.isSafeInteger(v)&&v>=0&&v<65537,"field range");const x=mod(residue(r.member_48_words_le_hex[j])-residue(r.anchor_48_words_le_hex[j]));need(Number(x)===v,"independent dyadic difference");return x;});
 });
 let det=1n,swaps=0;
 for(let col=0;col<48;col++){
   let pivot=col;while(pivot<48&&matrix[pivot][col]===0n)pivot++;need(pivot<48,"nonzero pivot");
   if(pivot!==col){[matrix[col],matrix[pivot]]=[matrix[pivot],matrix[col]];det=mod(-det);swaps++;}
   const val=matrix[col][col];det=mod(det*val);const inv=pow(val,P-2n);
   for(let row=col+1;row<48;row++){const scale=mod(matrix[row][col]*inv);for(let j=col;j<48;j++){matrix[row][j]=mod(matrix[row][j]-scale*matrix[col][j]);updates++;}need(matrix[row][col]===0n,"independent eliminated column");}
 }
 need(det!==0n&&Number(det)===cert.minor_determinant_mod_prime,"independent determinant");
 return {schema:"wsp-belief-minor-independent-BigInt-audit-v1",status:"PASS_NONZERO_MINOR_ARITHMETIC",prime:65537,width:48,determinant_mod_prime:Number(det),row_swaps:swaps,word_conversions:wordConversions,matrix_updates:updates,assertions,algorithm:"Independent numerator/denominator dyadic reduction with Fermat inverse; column-first row-pivot Gaussian determinant; producer basis/pivot records not used.",certificate_byte_and_membership_binding:"Separate original-file audit required; this checks certificate arithmetic only.",new_hidden_capture:0,model_calls:0,DP_calls:0,rank_search_calls:0};
}
